use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use rand::RngCore;
use shadowsocks_crypto::{CipherKind, v1, v2};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, split};
use tokio::net::{TcpStream, UdpSocket};

use crate::BoxedStream;
use crate::address::{decode_socks_addr, encode_socks_addr};
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::udp::{MAX_UDP_DATAGRAM, UdpSession};

const MAX_V1_CHUNK: usize = 0x3fff;
const MAX_V2_CHUNK: usize = 0xffff;
const DUPLEX_BUFFER: usize = 64 * 1024;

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
    tokio::spawn(async move {
        if let Err(error) = relay(server_side, tcp, kind, key, target).await {
            tracing::debug!(%error, "shadowsocks stream closed with error");
        }
    });

    Ok(Box::new(client))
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
    if kind.is_aead_2022() {
        return Err(ProxyError::Unsupported(format!(
            "shadowsocks 2022 UDP is not implemented for method `{kind}`"
        )));
    }
    let key = derive_key(kind, password)?;
    let socket = dialer.connect_udp_proxy_server(server, port).await?;
    Ok(Box::new(ShadowsocksUdpSession {
        socket,
        kind,
        key,
        target: target.clone(),
        buffer: vec![0u8; MAX_UDP_DATAGRAM],
    }))
}

struct ShadowsocksUdpSession {
    socket: UdpSocket,
    kind: CipherKind,
    key: Vec<u8>,
    target: Target,
    buffer: Vec<u8>,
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
        let length = self.socket.recv(&mut self.buffer).await?;
        let salt_len = self.kind.salt_len();
        let datagram = &self.buffer[..length];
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
