use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as _};
use aes::{Aes128, Aes256};
use async_trait::async_trait;
use base64::Engine as _;
use rand::RngCore;
use shadowsocks_crypto::v2::udp::UdpCipher;
use shadowsocks_crypto::{CipherKind, v1, v2};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, split};
use tokio::net::{TcpStream, UdpSocket};

use crate::BoxedStream;
use crate::address::{decode_socks_addr, encode_socks_addr};
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::udp::{MAX_UDP_DATAGRAM, UdpSession, recv_datagram};

const MAX_V1_CHUNK: usize = 0x3fff;
const MAX_V2_CHUNK: usize = 0xffff;
const DUPLEX_BUFFER: usize = 64 * 1024;

const SS2022_HEADER_TYPE_CLIENT: u8 = 0x00;
const SS2022_HEADER_TYPE_SERVER: u8 = 0x01;
const SS2022_TIMESTAMP_TOLERANCE: u64 = 30;
const SS2022_SESSION_CHANGE_INTERVAL: u64 = 60;
const SS2022_AES_HEADER_LEN: usize = 16;
const SS2022_CHACHA_NONCE_LEN: usize = 24;
const SS2022_MAX_SOCKS_ADDR_LEN: usize = 1 + 1 + 255 + 2;
const SS2022_WINDOW_BLOCK_BITS: u32 = 6;
const SS2022_WINDOW_BLOCK_SIZE: u64 = 1 << SS2022_WINDOW_BLOCK_BITS;
const SS2022_WINDOW_RING_BLOCKS: usize = 128;
const SS2022_WINDOW_SIZE: u64 = (SS2022_WINDOW_RING_BLOCKS as u64 - 1) * SS2022_WINDOW_BLOCK_SIZE;

pub(crate) async fn connect(
    server: &str,
    port: u16,
    method: &str,
    password: &str,
    target: &Target,
    dialer: &Dialer,
) -> Result<BoxedStream> {
    let kind = method.parse::<CipherKind>().map_err(|error| {
        ProxyError::Unsupported(format!("unsupported SS method `{method}`: {error}"))
    })?;
    let key = derive_key(kind, password)?;
    let tcp = dialer.connect_proxy_server(server, port).await?;

    let (client, server_side) = tokio::io::duplex(DUPLEX_BUFFER);
    let target = target.clone();
    let task = tokio::spawn(async move {
        if let Err(error) = relay(server_side, tcp, kind, key, target).await {
            tracing::debug!(%error, "shadowsocks stream closed with error");
        }
    });

    #[cfg(target_os = "linux")]
    if dialer.isolated_proxy() {
        return Ok(Box::new(isolated::Stream { client, task }));
    }
    drop(task);
    Ok(Box::new(client))
}

#[cfg(target_os = "linux")]
mod isolated {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
    use tokio::task::JoinHandle;

    pub(super) struct Stream {
        pub(super) client: DuplexStream,
        pub(super) task: JoinHandle<()>,
    }

    impl AsyncRead for Stream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.client).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Stream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.client).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.client).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.client).poll_shutdown(cx)
        }
    }

    impl Drop for Stream {
        fn drop(&mut self) {
            // A half-close still allows replies. Only full drop cancels a
            // downlink that could otherwise outlive the isolated TCP handler.
            self.task.abort();
        }
    }
}

pub(crate) async fn connect_udp(
    server: &str,
    port: u16,
    method: &str,
    password: &str,
    target: &Target,
    dialer: &Dialer,
) -> Result<Box<dyn UdpSession>> {
    let kind = method.parse::<CipherKind>().map_err(|error| {
        ProxyError::Unsupported(format!("unsupported SS method `{method}`: {error}"))
    })?;
    let key = derive_key(kind, password)?;
    let socket = dialer.connect_udp_proxy_server(server, port).await?;

    if kind.is_aead_2022() {
        let codec = Ss2022UdpCodec::new(kind, key)?;
        return Ok(Box::new(Ss2022UdpSession {
            socket,
            codec,
            target: target.clone(),
        }));
    }

    Ok(Box::new(ShadowsocksUdpSession {
        socket,
        kind,
        key,
        target: target.clone(),
    }))
}

struct ShadowsocksUdpSession {
    socket: UdpSocket,
    kind: CipherKind,
    key: Vec<u8>,
    target: Target,
}

#[async_trait]
impl UdpSession for ShadowsocksUdpSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let salt_len = self.kind.salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::rngs::OsRng.fill_bytes(&mut salt);

        let mut plaintext = Vec::with_capacity(1 + 255 + 2 + payload.len());
        encode_socks_addr(&self.target, &mut plaintext)?;
        plaintext.extend_from_slice(payload);

        let mut cipher = v1::Cipher::new(self.kind, &self.key, &salt);
        let tag_len = cipher.tag_len();
        plaintext.resize(plaintext.len() + tag_len, 0);
        cipher.encrypt_packet(&mut plaintext);

        if salt_len + plaintext.len() > MAX_UDP_DATAGRAM {
            return Err(ProxyError::Protocol(format!(
                "shadowsocks UDP datagram is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                salt_len + plaintext.len()
            )));
        }

        let mut datagram = Vec::with_capacity(salt_len + plaintext.len());
        datagram.extend_from_slice(&salt);
        datagram.extend_from_slice(&plaintext);
        self.socket.send(&datagram).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        recv_datagram(&self.socket, None, |datagram| self.decode(datagram)).await
    }
}

impl ShadowsocksUdpSession {
    fn decode(&self, datagram: &[u8]) -> Result<Vec<u8>> {
        let salt_len = self.kind.salt_len();
        if datagram.len() < salt_len {
            return Err(ProxyError::Protocol(
                "truncated shadowsocks UDP datagram".to_string(),
            ));
        }
        let (salt, ciphertext) = datagram.split_at(salt_len);

        let mut cipher = v1::Cipher::new(self.kind, &self.key, salt);
        let tag_len = cipher.tag_len();
        if ciphertext.len() < tag_len {
            return Err(ProxyError::Protocol(
                "truncated shadowsocks UDP ciphertext".to_string(),
            ));
        }
        let mut plaintext = ciphertext.to_vec();
        if !cipher.decrypt_packet(&mut plaintext) {
            return Err(ProxyError::Protocol(
                "shadowsocks UDP authentication failed".to_string(),
            ));
        }
        plaintext.truncate(plaintext.len().saturating_sub(tag_len));

        let (_source, consumed) = decode_socks_addr(&plaintext)?;
        Ok(plaintext[consumed..].to_vec())
    }
}

struct Ss2022UdpSession {
    socket: UdpSocket,
    codec: Ss2022UdpCodec,
    target: Target,
}

#[async_trait]
impl UdpSession for Ss2022UdpSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        let now = unix_timestamp()?;
        let datagram = self.codec.encode(&self.target, payload, now)?;
        self.socket.send(&datagram).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        recv_datagram(&self.socket, None, |datagram| {
            self.codec.decode(datagram, unix_timestamp()?)
        })
        .await
    }
}

struct Ss2022UdpCodec {
    kind: CipherKind,
    key: Vec<u8>,
    session_id: u64,
    next_packet_id: u64,
    send_cipher: UdpCipher,
    header_cipher: Option<AesHeaderCipher>,
    remote: RemoteSessions,
}

#[derive(Default)]
struct RemoteSessions {
    current: Option<RemoteSession>,
    last: Option<RemoteSession>,
    last_remote_seen: u64,
}

struct RemoteSession {
    id: u64,
    cipher: Option<UdpCipher>,
    window: SlidingWindow,
}

impl Ss2022UdpCodec {
    fn new(kind: CipherKind, key: Vec<u8>) -> Result<Self> {
        Self::with_session_id(kind, key, random_session_id())
    }

    fn with_session_id(kind: CipherKind, key: Vec<u8>, session_id: u64) -> Result<Self> {
        let (send_cipher, header_cipher) = match kind {
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
                let header_cipher = AesHeaderCipher::new(&key)?;
                (UdpCipher::new(kind, &key, session_id), Some(header_cipher))
            }
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => (UdpCipher::new(kind, &key, 0), None),
            _ => {
                return Err(ProxyError::Unsupported(format!(
                    "shadowsocks 2022 UDP is not implemented for method `{kind}`"
                )));
            }
        };
        Ok(Self {
            kind,
            key,
            session_id,
            next_packet_id: 0,
            send_cipher,
            header_cipher,
            remote: RemoteSessions::default(),
        })
    }

    fn encode(&mut self, target: &Target, payload: &[u8], now: u64) -> Result<Vec<u8>> {
        let packet_id = self.next_packet_id;
        self.next_packet_id = packet_id.checked_add(1).ok_or_else(|| {
            ProxyError::Protocol("shadowsocks 2022 UDP packet counter exhausted".to_string())
        })?;

        let header_len = if self.header_cipher.is_some() {
            SS2022_AES_HEADER_LEN
        } else {
            SS2022_CHACHA_NONCE_LEN
        };
        let tag_len = self.kind.tag_len();
        let max_payload = MAX_UDP_DATAGRAM
            .saturating_sub(header_len + tag_len + 1 + 8 + 2 + SS2022_MAX_SOCKS_ADDR_LEN);
        if payload.len() > max_payload {
            return Err(ProxyError::Protocol(format!(
                "shadowsocks 2022 UDP payload is {} bytes, maximum is {max_payload}",
                payload.len()
            )));
        }

        seal_udp_packet(
            self.kind,
            &self.send_cipher,
            self.header_cipher.as_ref(),
            self.session_id,
            packet_id,
            SS2022_HEADER_TYPE_CLIENT,
            None,
            target,
            payload,
            0,
            now,
        )
    }

    fn remote_cipher(&self, session_id: u64) -> Option<&UdpCipher> {
        if let Some(current) = &self.remote.current
            && current.id == session_id
        {
            return current.cipher.as_ref();
        }
        if let Some(last) = &self.remote.last
            && last.id == session_id
        {
            return last.cipher.as_ref();
        }
        None
    }

    fn decode(&mut self, datagram: &[u8], now: u64) -> Result<Vec<u8>> {
        let tag_len = self.kind.tag_len();
        let (session_id, packet_id, plaintext, new_cipher) =
            if let Some(header_cipher) = &self.header_cipher {
                if datagram.len() < SS2022_AES_HEADER_LEN + tag_len {
                    return Err(ProxyError::Protocol(
                        "truncated shadowsocks 2022 UDP packet".to_string(),
                    ));
                }

                let mut header = [0u8; SS2022_AES_HEADER_LEN];
                header.copy_from_slice(&datagram[..SS2022_AES_HEADER_LEN]);
                header_cipher.decrypt(&mut header);

                let mut session_bytes = [0u8; 8];
                session_bytes.copy_from_slice(&header[..8]);
                let session_id = u64::from_be_bytes(session_bytes);
                let mut packet_bytes = [0u8; 8];
                packet_bytes.copy_from_slice(&header[8..]);
                let packet_id = u64::from_be_bytes(packet_bytes);
                let nonce = &header[4..16];

                let mut plaintext = datagram[SS2022_AES_HEADER_LEN..].to_vec();
                let new_cipher = if let Some(cipher) = self.remote_cipher(session_id) {
                    if !cipher.decrypt_packet(nonce, &mut plaintext) {
                        return Err(ProxyError::Protocol(
                            "shadowsocks 2022 UDP authentication failed".to_string(),
                        ));
                    }
                    None
                } else {
                    let cipher = UdpCipher::new(self.kind, &self.key, session_id);
                    if !cipher.decrypt_packet(nonce, &mut plaintext) {
                        return Err(ProxyError::Protocol(
                            "shadowsocks 2022 UDP authentication failed".to_string(),
                        ));
                    }
                    Some(cipher)
                };
                plaintext.truncate(plaintext.len().saturating_sub(tag_len));
                (session_id, packet_id, plaintext, new_cipher)
            } else {
                if datagram.len() < SS2022_CHACHA_NONCE_LEN + tag_len + 16 {
                    return Err(ProxyError::Protocol(
                        "truncated shadowsocks 2022 UDP packet".to_string(),
                    ));
                }

                let mut nonce = [0u8; SS2022_CHACHA_NONCE_LEN];
                nonce.copy_from_slice(&datagram[..SS2022_CHACHA_NONCE_LEN]);
                let mut plaintext = datagram[SS2022_CHACHA_NONCE_LEN..].to_vec();
                if !self.send_cipher.decrypt_packet(&nonce, &mut plaintext) {
                    return Err(ProxyError::Protocol(
                        "shadowsocks 2022 UDP authentication failed".to_string(),
                    ));
                }
                plaintext.truncate(plaintext.len().saturating_sub(tag_len));

                let mut session_bytes = [0u8; 8];
                session_bytes.copy_from_slice(&plaintext[..8]);
                let session_id = u64::from_be_bytes(session_bytes);
                let mut packet_bytes = [0u8; 8];
                packet_bytes.copy_from_slice(&plaintext[8..16]);
                let packet_id = u64::from_be_bytes(packet_bytes);
                let body = plaintext[16..].to_vec();
                (session_id, packet_id, body, None)
            };

        let mut offset = 0;
        let header_type = take_u8(&plaintext, &mut offset)?;
        if header_type != SS2022_HEADER_TYPE_SERVER {
            return Err(ProxyError::Protocol(format!(
                "unexpected shadowsocks 2022 UDP header type {header_type}"
            )));
        }

        let timestamp = take_u64(&plaintext, &mut offset)?;
        if now.abs_diff(timestamp) > SS2022_TIMESTAMP_TOLERANCE {
            return Err(ProxyError::Protocol(format!(
                "shadowsocks 2022 UDP timestamp is outside the {SS2022_TIMESTAMP_TOLERANCE}s window"
            )));
        }

        let client_session_id = take_u64(&plaintext, &mut offset)?;
        if client_session_id != self.session_id {
            return Err(ProxyError::Protocol(
                "shadowsocks 2022 UDP response has the wrong client session id".to_string(),
            ));
        }

        let padding_len = take_u16(&plaintext, &mut offset)? as usize;
        let _padding = take(&plaintext, &mut offset, padding_len)?;
        let remaining = plaintext.get(offset..).ok_or_else(|| {
            ProxyError::Protocol("truncated shadowsocks 2022 UDP payload".to_string())
        })?;
        let (_source, consumed) = decode_socks_addr(remaining)?;
        offset = offset.checked_add(consumed).ok_or_else(|| {
            ProxyError::Protocol("invalid shadowsocks 2022 UDP source address".to_string())
        })?;
        let payload = plaintext.get(offset..).ok_or_else(|| {
            ProxyError::Protocol("truncated shadowsocks 2022 UDP payload".to_string())
        })?;
        if payload.len() > MAX_UDP_DATAGRAM {
            return Err(ProxyError::Protocol(format!(
                "shadowsocks 2022 UDP reply is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                payload.len()
            )));
        }

        self.accept_remote(session_id, packet_id, now, new_cipher)?;
        Ok(payload.to_vec())
    }

    fn accept_remote(
        &mut self,
        session_id: u64,
        packet_id: u64,
        now: u64,
        new_cipher: Option<UdpCipher>,
    ) -> Result<()> {
        if let Some(current) = self.remote.current.as_mut()
            && current.id == session_id
        {
            if !current.window.check(packet_id) {
                return Err(ProxyError::Protocol(
                    "shadowsocks 2022 UDP packet id was replayed".to_string(),
                ));
            }
            current.window.add(packet_id);
            return Ok(());
        }

        if let Some(last) = self.remote.last.as_mut()
            && last.id == session_id
        {
            if !last.window.check(packet_id) {
                return Err(ProxyError::Protocol(
                    "shadowsocks 2022 UDP packet id was replayed".to_string(),
                ));
            }
            last.window.add(packet_id);
            self.remote.last_remote_seen = now;
            return Ok(());
        }

        if self.remote.current.is_some() {
            if now.saturating_sub(self.remote.last_remote_seen) < SS2022_SESSION_CHANGE_INTERVAL {
                return Err(ProxyError::Protocol(format!(
                    "shadowsocks 2022 server changed sessions more than once per {SS2022_SESSION_CHANGE_INTERVAL}s"
                )));
            }
            self.remote.last = self.remote.current.take();
            self.remote.last_remote_seen = now;
        }

        let mut window = SlidingWindow::default();
        window.add(packet_id);
        self.remote.current = Some(RemoteSession {
            id: session_id,
            cipher: new_cipher,
            window,
        });
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_udp_packet(
    kind: CipherKind,
    cipher: &UdpCipher,
    header_cipher: Option<&AesHeaderCipher>,
    session_id: u64,
    packet_id: u64,
    header_type: u8,
    client_session_id: Option<u64>,
    target: &Target,
    payload: &[u8],
    padding_len: u16,
    now: u64,
) -> Result<Vec<u8>> {
    let client_id_len = if header_type == SS2022_HEADER_TYPE_SERVER {
        8
    } else {
        0
    };
    let mut body = Vec::with_capacity(
        1 + 8
            + client_id_len
            + 2
            + padding_len as usize
            + SS2022_MAX_SOCKS_ADDR_LEN
            + payload.len(),
    );
    body.push(header_type);
    body.extend_from_slice(&now.to_be_bytes());
    if header_type == SS2022_HEADER_TYPE_SERVER {
        let client_session_id = client_session_id.ok_or_else(|| {
            ProxyError::Protocol(
                "shadowsocks 2022 server packet is missing the client session id".to_string(),
            )
        })?;
        body.extend_from_slice(&client_session_id.to_be_bytes());
    } else if client_session_id.is_some() {
        return Err(ProxyError::Protocol(
            "shadowsocks 2022 client packet must not carry a client session id".to_string(),
        ));
    }
    body.extend_from_slice(&padding_len.to_be_bytes());
    body.resize(body.len() + padding_len as usize, 0);
    encode_socks_addr(target, &mut body)?;
    body.extend_from_slice(payload);

    let tag_len = kind.tag_len();
    let datagram = if let Some(header_cipher) = header_cipher {
        let mut header = [0u8; SS2022_AES_HEADER_LEN];
        header[..8].copy_from_slice(&session_id.to_be_bytes());
        header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let nonce = &header[4..16];

        let mut ciphertext = body;
        ciphertext.resize(ciphertext.len() + tag_len, 0);
        cipher.encrypt_packet(nonce, &mut ciphertext);
        header_cipher.encrypt(&mut header);

        let mut datagram = Vec::with_capacity(SS2022_AES_HEADER_LEN + ciphertext.len());
        datagram.extend_from_slice(&header);
        datagram.extend_from_slice(&ciphertext);
        datagram
    } else {
        let mut nonce = [0u8; SS2022_CHACHA_NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let mut plaintext = Vec::with_capacity(16 + body.len() + tag_len);
        plaintext.extend_from_slice(&session_id.to_be_bytes());
        plaintext.extend_from_slice(&packet_id.to_be_bytes());
        plaintext.extend_from_slice(&body);
        plaintext.resize(plaintext.len() + tag_len, 0);
        cipher.encrypt_packet(&nonce, &mut plaintext);

        let mut datagram = Vec::with_capacity(SS2022_CHACHA_NONCE_LEN + plaintext.len());
        datagram.extend_from_slice(&nonce);
        datagram.extend_from_slice(&plaintext);
        datagram
    };

    if datagram.len() > MAX_UDP_DATAGRAM {
        return Err(ProxyError::Protocol(format!(
            "shadowsocks 2022 UDP datagram is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
            datagram.len()
        )));
    }
    Ok(datagram)
}

enum AesHeaderCipher {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
}

impl AesHeaderCipher {
    fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key)
                .map(|cipher| Self::Aes128(Box::new(cipher)))
                .map_err(|error| {
                    ProxyError::Protocol(format!("invalid shadowsocks 2022 AES key: {error}"))
                }),
            32 => Aes256::new_from_slice(key)
                .map(|cipher| Self::Aes256(Box::new(cipher)))
                .map_err(|error| {
                    ProxyError::Protocol(format!("invalid shadowsocks 2022 AES key: {error}"))
                }),
            length => Err(ProxyError::Protocol(format!(
                "shadowsocks 2022 AES key is {length} bytes, expected 16 or 32"
            ))),
        }
    }

    fn encrypt(&self, block: &mut [u8; SS2022_AES_HEADER_LEN]) {
        let mut value = aes::Block::from(*block);
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(&mut value),
            Self::Aes256(cipher) => cipher.encrypt_block(&mut value),
        }
        block.copy_from_slice(&value);
    }

    fn decrypt(&self, block: &mut [u8; SS2022_AES_HEADER_LEN]) {
        let mut value = aes::Block::from(*block);
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(&mut value),
            Self::Aes256(cipher) => cipher.decrypt_block(&mut value),
        }
        block.copy_from_slice(&value);
    }
}

#[derive(Clone, Copy)]
struct SlidingWindow {
    last: u64,
    ring: [u64; SS2022_WINDOW_RING_BLOCKS],
}

impl Default for SlidingWindow {
    fn default() -> Self {
        Self {
            last: 0,
            ring: [0u64; SS2022_WINDOW_RING_BLOCKS],
        }
    }
}

impl SlidingWindow {
    fn check(&self, counter: u64) -> bool {
        if counter > self.last {
            return true;
        }
        if self.last - counter > SS2022_WINDOW_SIZE {
            return false;
        }
        let block = ((counter >> SS2022_WINDOW_BLOCK_BITS) & (SS2022_WINDOW_RING_BLOCKS as u64 - 1))
            as usize;
        let bit = counter & (SS2022_WINDOW_BLOCK_SIZE - 1);
        (self.ring[block] >> bit) & 1 == 0
    }

    fn add(&mut self, counter: u64) {
        let block = counter >> SS2022_WINDOW_BLOCK_BITS;
        if counter > self.last {
            let mut last_block = self.last >> SS2022_WINDOW_BLOCK_BITS;
            let diff = (block - last_block).min(SS2022_WINDOW_RING_BLOCKS as u64);
            for _ in 0..diff {
                last_block = (last_block + 1) & (SS2022_WINDOW_RING_BLOCKS as u64 - 1);
                self.ring[last_block as usize] = 0;
            }
            self.last = counter;
        }
        let block = (block & (SS2022_WINDOW_RING_BLOCKS as u64 - 1)) as usize;
        let bit = counter & (SS2022_WINDOW_BLOCK_SIZE - 1);
        self.ring[block] |= 1u64 << bit;
    }
}

fn random_session_id() -> u64 {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let id = u64::from_be_bytes(bytes);
    if id == 0 { 1 } else { id }
}

fn take<'a>(input: &'a [u8], offset: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| ProxyError::Protocol("shadowsocks 2022 UDP length overflow".to_string()))?;
    let slice = input
        .get(*offset..end)
        .ok_or_else(|| ProxyError::Protocol("truncated shadowsocks 2022 UDP packet".to_string()))?;
    *offset = end;
    Ok(slice)
}

fn take_u8(input: &[u8], offset: &mut usize) -> Result<u8> {
    let slice = take(input, offset, 1)?;
    Ok(slice[0])
}

fn take_u16(input: &[u8], offset: &mut usize) -> Result<u16> {
    let slice = take(input, offset, 2)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn take_u64(input: &[u8], offset: &mut usize) -> Result<u64> {
    let slice = take(input, offset, 8)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Ok(u64::from_be_bytes(bytes))
}

fn derive_key(kind: CipherKind, password: &str) -> Result<Vec<u8>> {
    let key_len = kind.key_len();
    if kind.is_aead_2022() {
        let key = base64::engine::general_purpose::STANDARD
            .decode(password)
            .map_err(|error| {
                ProxyError::Protocol(format!("invalid base64 shadowsocks PSK: {error}"))
            })?;
        if key.len() != key_len {
            return Err(ProxyError::Protocol(format!(
                "shadowsocks PSK is {} bytes, expected {key_len}",
                key.len()
            )));
        }
        Ok(key)
    } else if kind.is_aead() {
        let mut key = vec![0u8; key_len];
        v1::openssl_bytes_to_key(password.as_bytes(), &mut key);
        Ok(key)
    } else {
        Err(ProxyError::Unsupported(format!(
            "shadowsocks method `{kind}` is not an AEAD cipher"
        )))
    }
}

enum Cipher {
    V1(v1::Cipher),
    V2(v2::tcp::TcpCipher),
}

impl Cipher {
    fn new(kind: CipherKind, key: &[u8], salt: &[u8]) -> Self {
        if kind.is_aead_2022() {
            Self::V2(v2::tcp::TcpCipher::new(kind, key, salt))
        } else {
            Self::V1(v1::Cipher::new(kind, key, salt))
        }
    }

    fn tag_len(&self) -> usize {
        match self {
            Self::V1(cipher) => cipher.tag_len(),
            Self::V2(cipher) => cipher.tag_len(),
        }
    }

    fn encrypt(&mut self, packet: &mut Vec<u8>) {
        packet.resize(packet.len() + self.tag_len(), 0);
        match self {
            Self::V1(cipher) => cipher.encrypt_packet(packet),
            Self::V2(cipher) => cipher.encrypt_packet(packet),
        }
    }

    fn decrypt(&mut self, packet: &mut Vec<u8>) -> bool {
        let tag_len = self.tag_len();
        let result = match self {
            Self::V1(cipher) => cipher.decrypt_packet(packet),
            Self::V2(cipher) => cipher.decrypt_packet(packet),
        };
        if result {
            packet.truncate(packet.len().saturating_sub(tag_len));
        }
        result
    }
}

async fn relay(
    server_side: DuplexStream,
    tcp: TcpStream,
    kind: CipherKind,
    key: Vec<u8>,
    target: Target,
) -> Result<()> {
    let (mut plain_read, mut plain_write) = split(server_side);
    let (mut tcp_read, mut tcp_write) = split(tcp);

    let mut send_salt = vec![0u8; kind.salt_len()];
    rand::rngs::OsRng.fill_bytes(&mut send_salt);
    let mut send_cipher = Cipher::new(kind, &key, &send_salt);

    if kind.is_aead_2022() {
        write_v2_request(&mut tcp_write, &mut send_cipher, &target, &send_salt).await?;
    } else {
        tcp_write.write_all(&send_salt).await?;
        let mut header = Vec::with_capacity(32);
        encode_socks_addr(&target, &mut header)?;
        write_frames(&mut tcp_write, &mut send_cipher, &header, MAX_V1_CHUNK).await?;
    }

    let uplink = async {
        let max_chunk = if kind.is_aead_2022() {
            MAX_V2_CHUNK
        } else {
            MAX_V1_CHUNK
        };
        let mut buffer = vec![0u8; DUPLEX_BUFFER];
        loop {
            let read = plain_read.read(&mut buffer).await?;
            if read == 0 {
                tcp_write.shutdown().await?;
                return Ok::<(), ProxyError>(());
            }
            write_frames(&mut tcp_write, &mut send_cipher, &buffer[..read], max_chunk).await?;
        }
    };

    let downlink = async {
        let mut recv_salt = vec![0u8; kind.salt_len()];
        tcp_read.read_exact(&mut recv_salt).await?;
        let mut recv_cipher = Cipher::new(kind, &key, &recv_salt);

        if kind.is_aead_2022() {
            let first =
                read_v2_response_header(&mut tcp_read, &mut recv_cipher, &send_salt).await?;
            if !first.is_empty() {
                plain_write.write_all(&first).await?;
            }
        }

        let max_chunk = if kind.is_aead_2022() {
            MAX_V2_CHUNK
        } else {
            MAX_V1_CHUNK
        };
        loop {
            match read_frame(&mut tcp_read, &mut recv_cipher, max_chunk).await {
                Ok(payload) => {
                    if !payload.is_empty() {
                        plain_write.write_all(&payload).await?;
                    }
                }
                Err(ProxyError::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    plain_write.shutdown().await?;
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
    };

    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

async fn write_v2_request<W>(
    writer: &mut W,
    cipher: &mut Cipher,
    target: &Target,
    salt: &[u8],
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let timestamp = unix_timestamp()?;

    let mut variable = Vec::with_capacity(64);
    encode_socks_addr(target, &mut variable)?;

    let padding_len = 1 + (rand::random::<u16>() % 64) as usize;
    variable.extend_from_slice(&(padding_len as u16).to_be_bytes());
    let mut padding = vec![0u8; padding_len];
    rand::rngs::OsRng.fill_bytes(&mut padding);
    variable.extend_from_slice(&padding);

    if variable.len() > u16::MAX as usize {
        return Err(ProxyError::Protocol(
            "shadowsocks 2022 request header is too large".to_string(),
        ));
    }

    let mut fixed = Vec::with_capacity(11);
    fixed.push(0x00);
    fixed.extend_from_slice(&timestamp.to_be_bytes());
    fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());

    let mut fixed_encrypted = fixed;
    cipher.encrypt(&mut fixed_encrypted);
    let mut variable_encrypted = variable;
    cipher.encrypt(&mut variable_encrypted);

    let mut packet =
        Vec::with_capacity(salt.len() + fixed_encrypted.len() + variable_encrypted.len());
    packet.extend_from_slice(salt);
    packet.extend_from_slice(&fixed_encrypted);
    packet.extend_from_slice(&variable_encrypted);
    writer.write_all(&packet).await?;
    Ok(())
}

async fn read_v2_response_header<R>(
    reader: &mut R,
    cipher: &mut Cipher,
    request_salt: &[u8],
) -> Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let tag_len = cipher.tag_len();
    let fixed_len = 1 + 8 + request_salt.len() + 2;
    let mut fixed = vec![0u8; fixed_len + tag_len];
    reader.read_exact(&mut fixed).await?;
    if !cipher.decrypt(&mut fixed) {
        return Err(ProxyError::Protocol(
            "shadowsocks 2022 response header authentication failed".to_string(),
        ));
    }
    if fixed[0] != 0x01 {
        return Err(ProxyError::Protocol(format!(
            "unexpected shadowsocks 2022 response type {}",
            fixed[0]
        )));
    }
    if &fixed[9..9 + request_salt.len()] != request_salt {
        return Err(ProxyError::Protocol(
            "shadowsocks 2022 response salt does not match request".to_string(),
        ));
    }
    let length = u16::from_be_bytes([
        fixed[9 + request_salt.len()],
        fixed[10 + request_salt.len()],
    ]) as usize;
    if length > MAX_V2_CHUNK {
        return Err(ProxyError::Protocol(format!(
            "invalid shadowsocks 2022 response length {length}"
        )));
    }

    let mut payload = vec![0u8; length + tag_len];
    reader.read_exact(&mut payload).await?;
    if !cipher.decrypt(&mut payload) {
        return Err(ProxyError::Protocol(
            "shadowsocks 2022 response payload authentication failed".to_string(),
        ));
    }
    Ok(payload)
}

fn unix_timestamp() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| ProxyError::Protocol(format!("system clock error: {error}")))
}

async fn write_frames<W>(
    writer: &mut W,
    cipher: &mut Cipher,
    data: &[u8],
    max_chunk: usize,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    for chunk in data.chunks(max_chunk) {
        let mut length = (chunk.len() as u16).to_be_bytes().to_vec();
        cipher.encrypt(&mut length);
        writer.write_all(&length).await?;

        let mut payload = chunk.to_vec();
        cipher.encrypt(&mut payload);
        writer.write_all(&payload).await?;
    }
    Ok(())
}

async fn read_frame<R>(reader: &mut R, cipher: &mut Cipher, max_chunk: usize) -> Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let tag_len = cipher.tag_len();
    let mut length = vec![0u8; 2 + tag_len];
    reader.read_exact(&mut length).await?;
    if !cipher.decrypt(&mut length) {
        return Err(ProxyError::Protocol(
            "shadowsocks length authentication failed".to_string(),
        ));
    }
    let length = u16::from_be_bytes([length[0], length[1]]) as usize;
    if length > max_chunk {
        return Err(ProxyError::Protocol(format!(
            "invalid shadowsocks chunk length {length}"
        )));
    }

    let mut payload = vec![0u8; length + tag_len];
    reader.read_exact(&mut payload).await?;
    if !cipher.decrypt(&mut payload) {
        return Err(ProxyError::Protocol(
            "shadowsocks payload authentication failed".to_string(),
        ));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetHost;

    const NOW: u64 = 1_700_000_000;
    const CLIENT_SESSION: u64 = 0x0102_0304_0506_0708;
    const SERVER_SESSION: u64 = 0x1112_1314_1516_1718;

    fn key_16() -> Vec<u8> {
        (0u8..16).collect()
    }

    fn key_32() -> Vec<u8> {
        (0u8..32).collect()
    }

    fn sample_target() -> Target {
        Target::new(TargetHost::Domain("example.invalid".to_string()), 53).expect("target")
    }

    fn methods() -> [(CipherKind, Vec<u8>); 3] {
        [
            (CipherKind::AEAD2022_BLAKE3_AES_128_GCM, key_16()),
            (CipherKind::AEAD2022_BLAKE3_AES_256_GCM, key_32()),
            (CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305, key_32()),
        ]
    }

    #[allow(clippy::too_many_arguments)]
    fn server_packet(
        kind: CipherKind,
        key: &[u8],
        client_session_id: u64,
        server_session_id: u64,
        packet_id: u64,
        timestamp: u64,
        target: &Target,
        payload: &[u8],
        padding_len: u16,
    ) -> Vec<u8> {
        let header_cipher = match kind {
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
                Some(AesHeaderCipher::new(key).expect("AES header cipher"))
            }
            _ => None,
        };
        let cipher = UdpCipher::new(kind, key, server_session_id);
        seal_udp_packet(
            kind,
            &cipher,
            header_cipher.as_ref(),
            server_session_id,
            packet_id,
            SS2022_HEADER_TYPE_SERVER,
            Some(client_session_id),
            target,
            payload,
            padding_len,
            timestamp,
        )
        .expect("server packet")
    }

    struct DecodedClientPacket {
        session_id: u64,
        packet_id: u64,
        header_type: u8,
        timestamp: u64,
        padding_len: u16,
        source: Target,
        payload: Vec<u8>,
    }

    fn open_client_packet(kind: CipherKind, key: &[u8], packet: &[u8]) -> DecodedClientPacket {
        let (session_id, packet_id, body) = match kind {
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
                let header_cipher = AesHeaderCipher::new(key).expect("AES header cipher");
                let mut header = [0u8; SS2022_AES_HEADER_LEN];
                header.copy_from_slice(&packet[..SS2022_AES_HEADER_LEN]);
                header_cipher.decrypt(&mut header);

                let mut session_bytes = [0u8; 8];
                session_bytes.copy_from_slice(&header[..8]);
                let session_id = u64::from_be_bytes(session_bytes);
                let mut packet_bytes = [0u8; 8];
                packet_bytes.copy_from_slice(&header[8..]);
                let packet_id = u64::from_be_bytes(packet_bytes);
                let nonce = &header[4..16];

                let cipher = UdpCipher::new(kind, key, session_id);
                let mut plaintext = packet[SS2022_AES_HEADER_LEN..].to_vec();
                assert!(cipher.decrypt_packet(nonce, &mut plaintext));
                plaintext.truncate(plaintext.len() - kind.tag_len());
                (session_id, packet_id, plaintext)
            }
            _ => {
                let mut nonce = [0u8; SS2022_CHACHA_NONCE_LEN];
                nonce.copy_from_slice(&packet[..SS2022_CHACHA_NONCE_LEN]);
                let cipher = UdpCipher::new(kind, key, 0);
                let mut plaintext = packet[SS2022_CHACHA_NONCE_LEN..].to_vec();
                assert!(cipher.decrypt_packet(&nonce, &mut plaintext));
                plaintext.truncate(plaintext.len() - kind.tag_len());

                let mut session_bytes = [0u8; 8];
                session_bytes.copy_from_slice(&plaintext[..8]);
                let session_id = u64::from_be_bytes(session_bytes);
                let mut packet_bytes = [0u8; 8];
                packet_bytes.copy_from_slice(&plaintext[8..16]);
                let packet_id = u64::from_be_bytes(packet_bytes);
                (session_id, packet_id, plaintext[16..].to_vec())
            }
        };

        let mut offset = 0;
        let header_type = take_u8(&body, &mut offset).expect("header type");
        let timestamp = take_u64(&body, &mut offset).expect("timestamp");
        let padding_len = take_u16(&body, &mut offset).expect("padding length");
        let _padding = take(&body, &mut offset, padding_len as usize).expect("padding");
        let (source, consumed) = decode_socks_addr(&body[offset..]).expect("source");
        offset += consumed;
        DecodedClientPacket {
            session_id,
            packet_id,
            header_type,
            timestamp,
            padding_len,
            source,
            payload: body[offset..].to_vec(),
        }
    }

    #[test]
    fn client_packets_use_reference_layout() {
        for (kind, key) in methods() {
            let mut codec =
                Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
            let target = sample_target();
            let packet = codec.encode(&target, b"payload", NOW).expect("packet");
            let decoded = open_client_packet(kind, &key, &packet);
            assert_eq!(decoded.session_id, CLIENT_SESSION);
            assert_eq!(decoded.packet_id, 0);
            assert_eq!(decoded.header_type, SS2022_HEADER_TYPE_CLIENT);
            assert_eq!(decoded.timestamp, NOW);
            assert_eq!(decoded.padding_len, 0);
            assert_eq!(decoded.source, target);
            assert_eq!(decoded.payload.as_slice(), b"payload");

            let second = codec.encode(&target, b"next", NOW).expect("packet");
            let decoded = open_client_packet(kind, &key, &second);
            assert_eq!(decoded.packet_id, 1);
            if matches!(kind, CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305) {
                assert_ne!(
                    &packet[..SS2022_CHACHA_NONCE_LEN],
                    &second[..SS2022_CHACHA_NONCE_LEN]
                );
            } else {
                assert_ne!(
                    &packet[..SS2022_AES_HEADER_LEN],
                    &second[..SS2022_AES_HEADER_LEN]
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn isolated_tcp_relay_survives_half_close_and_stops_on_drop() -> Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let dialer = Dialer::default().with_isolated_proxy();
            let client = connect(
                "127.0.0.1",
                listener.local_addr()?.port(),
                "aes-128-gcm",
                "test",
                &sample_target(),
                &dialer,
            )
            .await?;
            let (mut peer, _) = listener.accept().await?;
            let (mut reader, mut writer) = split(client);
            writer.shutdown().await?;
            drop(writer);
            let mut request = Vec::new();
            peer.read_to_end(&mut request).await?;
            assert!(!request.is_empty());

            let kind = "aes-128-gcm".parse().expect("AEAD method");
            let salt = key_16();
            let mut cipher = Cipher::new(kind, &derive_key(kind, "test")?, &salt);
            peer.write_all(&salt).await?;
            write_frames(&mut peer, &mut cipher, b"pong", MAX_V1_CHUNK).await?;
            let mut reply = [0; 4];
            reader.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"pong");

            // The relay is the only spawned task. Keep the peer open and silent
            // so the pending downlink cannot finish by seeing EOF.
            let metrics = tokio::runtime::Handle::current().metrics();
            assert_eq!(metrics.num_alive_tasks(), 1);
            drop(reader);
            while metrics.num_alive_tasks() != 0 {
                tokio::task::yield_now().await;
            }
            Ok(())
        })
        .await
        .expect("dropping the last stream half must stop the idle relay")
    }

    #[tokio::test]
    async fn legacy_udp_receives_an_authenticated_empty_payload() -> Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(socket.local_addr()?).await?;
        let mut session = ShadowsocksUdpSession {
            socket,
            kind: "aes-128-gcm".parse().expect("AEAD method"),
            key: key_16(),
            target: sample_target(),
        };
        session.send(&[]).await?;
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), session.recv())
            .await
            .expect("legacy reply")?;
        assert!(reply.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn udp_2022_receive_checks_authentication_before_replay_state() -> Result<()> {
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(peer.local_addr()?).await?;
        let addr = socket.local_addr()?;
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let mut session = Ss2022UdpSession {
            socket,
            codec: Ss2022UdpCodec::with_session_id(kind, key_16(), CLIENT_SESSION)?,
            target: sample_target(),
        };
        let packet = server_packet(
            kind,
            &key_16(),
            CLIENT_SESSION,
            SERVER_SESSION,
            1,
            unix_timestamp()?,
            &session.target,
            b"reply",
            0,
        );
        let mut tampered = packet.clone();
        *tampered.last_mut().expect("authentication tag") ^= 1;
        let wait = std::time::Duration::from_secs(2);
        for datagram in [&tampered, &packet, &packet] {
            peer.send_to(datagram, addr).await?;
        }
        tokio::time::timeout(wait, async {
            let error = session.recv().await.expect_err("tampered reply");
            assert!(matches!(error, ProxyError::Protocol(msg) if msg.contains("authentication")));
            assert_eq!(session.recv().await?, b"reply");
            let error = session.recv().await.expect_err("replayed reply");
            assert!(matches!(error, ProxyError::Protocol(msg) if msg.contains("replayed")));
            Ok(())
        })
        .await
        .expect("2022 replies")
    }

    #[test]
    fn server_packets_decode_for_all_methods() {
        for (kind, key) in methods() {
            let mut codec =
                Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
            let packet = server_packet(
                kind,
                &key,
                CLIENT_SESSION,
                SERVER_SESSION,
                0,
                NOW,
                &sample_target(),
                b"reply",
                0,
            );
            assert_eq!(
                codec.decode(&packet, NOW).expect("decode").as_slice(),
                b"reply"
            );
        }
    }

    #[test]
    fn decoder_skips_server_padding() {
        for (kind, key) in methods() {
            let mut codec =
                Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
            let packet = server_packet(
                kind,
                &key,
                CLIENT_SESSION,
                SERVER_SESSION,
                0,
                NOW,
                &sample_target(),
                b"reply",
                7,
            );
            assert_eq!(
                codec.decode(&packet, NOW).expect("decode").as_slice(),
                b"reply"
            );
        }
    }

    #[test]
    fn decoder_rejects_tampered_packets() {
        for (kind, key) in methods() {
            let mut codec =
                Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
            let mut packet = server_packet(
                kind,
                &key,
                CLIENT_SESSION,
                SERVER_SESSION,
                0,
                NOW,
                &sample_target(),
                b"reply",
                0,
            );
            let index = packet.len() / 2;
            packet[index] ^= 0x01;
            let error = codec.decode(&packet, NOW).expect_err("tampered");
            assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
        }
    }

    #[test]
    fn decoder_rejects_truncated_packets() {
        for (kind, key) in methods() {
            let packet = server_packet(
                kind,
                &key,
                CLIENT_SESSION,
                SERVER_SESSION,
                0,
                NOW,
                &sample_target(),
                b"reply",
                0,
            );
            for cut in [0, 1, 15, 16, 23, 24, 31, packet.len() - 1] {
                if cut >= packet.len() {
                    continue;
                }
                let mut codec = Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION)
                    .expect("codec");
                let error = codec.decode(&packet[..cut], NOW).expect_err("truncated");
                assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
            }
        }
    }

    #[test]
    fn decoder_rejects_replayed_packets() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = key_16();
        let mut codec =
            Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
        let packet = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION,
            0,
            NOW,
            &sample_target(),
            b"reply",
            0,
        );
        assert_eq!(
            codec.decode(&packet, NOW).expect("first").as_slice(),
            b"reply"
        );
        let error = codec.decode(&packet, NOW).expect_err("replay");
        assert!(error.to_string().contains("replayed"), "{error:?}");
    }

    #[test]
    fn decoder_rejects_stale_timestamps() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = key_16();
        let mut codec =
            Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
        let target = sample_target();
        for timestamp in [
            NOW - SS2022_TIMESTAMP_TOLERANCE - 1,
            NOW + SS2022_TIMESTAMP_TOLERANCE + 1,
        ] {
            let packet = server_packet(
                kind,
                &key,
                CLIENT_SESSION,
                SERVER_SESSION,
                0,
                timestamp,
                &target,
                b"reply",
                0,
            );
            let error = codec.decode(&packet, NOW).expect_err("timestamp");
            assert!(error.to_string().contains("timestamp"), "{error:?}");
        }

        let boundary = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION,
            0,
            NOW - SS2022_TIMESTAMP_TOLERANCE,
            &target,
            b"reply",
            0,
        );
        assert_eq!(
            codec.decode(&boundary, NOW).expect("boundary").as_slice(),
            b"reply"
        );
    }

    #[test]
    fn decoder_rejects_wrong_client_session() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = key_16();
        let mut codec =
            Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
        let packet = server_packet(
            kind,
            &key,
            CLIENT_SESSION + 1,
            SERVER_SESSION,
            0,
            NOW,
            &sample_target(),
            b"reply",
            0,
        );
        let error = codec.decode(&packet, NOW).expect_err("client session");
        assert!(error.to_string().contains("client session"), "{error:?}");
    }

    #[test]
    fn decoder_rejects_bad_header_type() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = key_16();
        let header_cipher = AesHeaderCipher::new(&key).expect("header cipher");
        let cipher = UdpCipher::new(kind, &key, SERVER_SESSION);
        let packet = seal_udp_packet(
            kind,
            &cipher,
            Some(&header_cipher),
            SERVER_SESSION,
            0,
            SS2022_HEADER_TYPE_CLIENT,
            None,
            &sample_target(),
            b"reply",
            0,
            NOW,
        )
        .expect("packet");
        let mut codec = Ss2022UdpCodec::with_session_id(kind, key, CLIENT_SESSION).expect("codec");
        let error = codec.decode(&packet, NOW).expect_err("header type");
        assert!(error.to_string().contains("header type"), "{error:?}");
    }

    #[test]
    fn decoder_rotates_server_sessions() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = key_16();
        let target = sample_target();
        let mut codec =
            Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");

        let first = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION,
            0,
            NOW,
            &target,
            b"one",
            0,
        );
        assert_eq!(codec.decode(&first, NOW).expect("first").as_slice(), b"one");

        // The first server session change is accepted and starts the rate limit.
        let second = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION + 1,
            0,
            NOW,
            &target,
            b"two",
            0,
        );
        assert_eq!(
            codec.decode(&second, NOW).expect("second").as_slice(),
            b"two"
        );

        let third = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION + 2,
            0,
            NOW,
            &target,
            b"three",
            0,
        );
        let error = codec.decode(&third, NOW).expect_err("rate limited");
        assert!(error.to_string().contains("changed sessions"), "{error:?}");

        let later = NOW + SS2022_SESSION_CHANGE_INTERVAL;
        let fourth = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION + 3,
            0,
            later,
            &target,
            b"four",
            0,
        );
        assert_eq!(
            codec.decode(&fourth, later).expect("fourth").as_slice(),
            b"four"
        );

        // Packets from the immediately previous session remain acceptable.
        let old = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION + 1,
            1,
            later,
            &target,
            b"old",
            0,
        );
        assert_eq!(codec.decode(&old, later).expect("old").as_slice(), b"old");
    }

    #[test]
    fn encoder_rejects_oversized_payload_and_exhausted_counter() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = key_16();
        let mut codec = Ss2022UdpCodec::with_session_id(kind, key, CLIENT_SESSION).expect("codec");
        let error = codec
            .encode(&sample_target(), &vec![0u8; MAX_UDP_DATAGRAM], NOW)
            .expect_err("oversized");
        assert!(error.to_string().contains("maximum"), "{error:?}");

        codec.next_packet_id = u64::MAX;
        let error = codec
            .encode(&sample_target(), b"x", NOW)
            .expect_err("exhausted");
        assert!(error.to_string().contains("counter"), "{error:?}");
    }

    #[test]
    fn encoder_and_decoder_allow_empty_payloads() {
        let kind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = key_16();
        let target = sample_target();
        let mut codec =
            Ss2022UdpCodec::with_session_id(kind, key.clone(), CLIENT_SESSION).expect("codec");
        let packet = codec.encode(&target, &[], NOW).expect("empty packet");
        let decoded = open_client_packet(kind, &key, &packet);
        assert_eq!(decoded.padding_len, 0);
        assert!(decoded.payload.is_empty());

        let reply = server_packet(
            kind,
            &key,
            CLIENT_SESSION,
            SERVER_SESSION,
            0,
            NOW,
            &target,
            &[],
            0,
        );
        assert!(codec.decode(&reply, NOW).expect("empty reply").is_empty());
    }

    #[test]
    fn sliding_window_rejects_replays_and_stale_counters() {
        let mut window = SlidingWindow::default();
        assert!(window.check(0));
        window.add(0);
        assert!(!window.check(0));

        assert!(window.check(1));
        window.add(1);
        assert!(!window.check(1));

        assert!(window.check(SS2022_WINDOW_SIZE + 1));
        window.add(SS2022_WINDOW_SIZE + 1);
        assert!(!window.check(1));

        window.add(SS2022_WINDOW_SIZE * 2);
        assert!(!window.check(1));
        assert!(window.check(SS2022_WINDOW_SIZE + 2));
    }

    #[test]
    fn take_rejects_out_of_bounds_lengths() {
        let mut offset = 0;
        let error = take(&[0u8; 2], &mut offset, 3).expect_err("truncated");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");

        let mut offset = usize::MAX;
        let error = take(&[0u8; 2], &mut offset, 2).expect_err("overflow");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
    }
}
