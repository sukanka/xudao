use std::borrow::Cow;
use std::io;
use std::net::Shutdown;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use russh::client::{self, AuthResult};
use russh::keys::{
    Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
};
use russh::{ChannelStream, MethodKind, Preferred};
use socket2::{SockRef, Socket};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::{BoxedStream, Dialer, ProxyError, Result, Target, TargetHost};

const PHASE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SESSIONS: usize = 32;

#[derive(Clone)]
pub struct SshOutbound {
    server: String,
    port: u16,
    username: String,
    password: Option<String>,
    private_key: Option<Arc<PrivateKey>>,
    pins: Arc<[PublicKey]>,
    config: Arc<client::Config>,
    sessions: Arc<Semaphore>,
}

impl SshOutbound {
    pub fn new(
        server: String,
        port: u16,
        username: String,
        password: Option<String>,
        private_key: Option<Arc<PrivateKey>>,
        pins: Arc<[PublicKey]>,
        host_key_algorithms: Vec<Algorithm>,
    ) -> Self {
        let config = client::Config {
            preferred: Preferred {
                key: Cow::Owned(host_key_algorithms),
                ..Preferred::default()
            },
            channel_buffer_size: 16,
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            ..client::Config::default()
        };
        Self {
            server,
            port,
            username,
            password,
            private_key,
            pins,
            config: Arc::new(config),
            sessions: Arc::new(Semaphore::new(MAX_SESSIONS)),
        }
    }

    pub(crate) async fn connect(&self, target: &Target, dialer: &Dialer) -> Result<BoxedStream> {
        let permit = Arc::clone(&self.sessions)
            .try_acquire_owned()
            .map_err(|_| {
                ProxyError::Connect("SSH outbound has reached its session limit [ssh-limit]".into())
            })?;
        let socket = timeout(
            PHASE_TIMEOUT,
            dialer.connect_proxy_server(&self.server, self.port),
        )
        .await
        .map_err(|_| ProxyError::Timeout("SSH server dial [ssh-dial]".into()))??;
        // russh can own the socket in a spawned task before returning a handle.
        // Closing both directions also terminates a cancelled key exchange.
        let socket_guard = ShutdownSocket(SockRef::from(&socket).try_clone()?);
        let mut session = timeout(
            PHASE_TIMEOUT,
            client::connect_stream(
                Arc::clone(&self.config),
                socket,
                VerifyHostKey(Arc::clone(&self.pins)),
            ),
        )
        .await
        .map_err(|_| ProxyError::Timeout("SSH key exchange [ssh-handshake]".into()))?
        .map_err(|error| match error {
            russh::Error::UnknownKey => ProxyError::Connect(
                "SSH server host key does not match a pin [ssh-host-key]".into(),
            ),
            _ => ProxyError::Connect("SSH key exchange failed [ssh-handshake]".into()),
        })?;
        timeout(PHASE_TIMEOUT, self.authenticate(&mut session))
            .await
            .map_err(|_| ProxyError::Timeout("SSH client authentication [ssh-auth]".into()))??;

        let host = match &target.host {
            TargetHost::Ip(ip) => Cow::Owned(ip.to_string()),
            TargetHost::Domain(domain) => Cow::Borrowed(domain.as_str()),
        };
        let channel = timeout(
            PHASE_TIMEOUT,
            session.channel_open_direct_tcpip(host, u32::from(target.port), "0.0.0.0", 0),
        )
        .await
        .map_err(|_| ProxyError::Timeout("SSH direct-tcpip channel open [ssh-channel]".into()))?
        .map_err(|_| {
            ProxyError::Connect(
                "SSH server could not open direct-tcpip channel [ssh-channel]".into(),
            )
        })?;
        Ok(Box::new(SshStream {
            channel: channel.into_stream(),
            _session: session,
            _socket: socket_guard,
            _permit: permit,
        }))
    }

    async fn authenticate(&self, session: &mut client::Handle<VerifyHostKey>) -> Result<()> {
        let failed = || ProxyError::Connect("SSH client authentication failed [ssh-auth]".into());
        if let Some(key) = &self.private_key {
            let hash = if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
                // Old servers can omit server-sig-algs. Try SHA-512 in that
                // case and never construct an RSA/SHA-1 authentication request.
                session
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|_| failed())?
                    .unwrap_or(Some(HashAlg::Sha512))
            } else {
                None
            };
            if !matches!(key.algorithm(), Algorithm::Rsa { .. }) || hash.is_some() {
                match session
                    .authenticate_publickey(
                        &self.username,
                        PrivateKeyWithHashAlg::new(Arc::clone(key), hash),
                    )
                    .await
                    .map_err(|_| failed())?
                {
                    AuthResult::Success => return Ok(()),
                    AuthResult::Failure {
                        remaining_methods, ..
                    } if remaining_methods.contains(&MethodKind::Password) => {}
                    AuthResult::Failure { .. } => return Err(failed()),
                }
            }
        }
        if let Some(password) = &self.password
            && session
                .authenticate_password(&self.username, password)
                .await
                .map_err(|_| failed())?
                .success()
        {
            return Ok(());
        }
        Err(failed())
    }
}

struct VerifyHostKey(Arc<[PublicKey]>);

impl client::Handler for VerifyHostKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = presented else {
            return Ok(false);
        };
        Ok(self.0.iter().any(|pin| pin.key_data() == key.key_data()))
    }
}

struct ShutdownSocket(Socket);

impl Drop for ShutdownSocket {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

struct SshStream {
    channel: ChannelStream<client::Msg>,
    _session: client::Handle<VerifyHostKey>,
    _socket: ShutdownSocket,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for SshStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.channel).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.channel).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.channel).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.channel).poll_shutdown(cx)
    }
}
