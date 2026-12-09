use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
#[cfg(test)]
use aes::cipher::BlockCipherDecrypt;
use aes::cipher::{BlockCipherEncrypt, KeyInit as _};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use async_trait::async_trait;
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, WriteHalf, split};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Duration, timeout};
use uuid::Uuid;

use crate::BoxedStream;
use crate::address::encode_port_then_addr;
use crate::dialer::Dialer;
use crate::error::{ProxyError, Result};
use crate::target::Target;
use crate::transport::{ProxyTransport, connect_transport};
use crate::udp::{MAX_UDP_DATAGRAM, UDP_CHANNEL_CAPACITY, UdpSession};
use crate::ws::WsOptions;

const DUPLEX_BUFFER: usize = 64 * 1024;
const MAX_WRITE_CHUNK: usize = 8 * 1024;
const MAX_READ_CHUNK: usize = u16::MAX as usize;
const MAX_RESPONSE_HEADER: usize = 1024;
const HEADER_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const VMESS_CHUNK_TAG_LEN: usize = 16;
/// Packet mode carries one datagram per AEAD chunk. The 16-byte authentication
/// tag is included in the 16-bit chunk length, so a datagram cannot exceed
/// 65519 bytes even though `MAX_UDP_DATAGRAM` is slightly larger.
const MAX_VMESS_UDP_PAYLOAD: usize = u16::MAX as usize - VMESS_CHUNK_TAG_LEN;
const COMMAND_TCP: u8 = 0x01;
const COMMAND_UDP: u8 = 0x02;
const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const KDF_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_HEADER_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_HEADER_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const KDF_RESPONSE_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_RESPONSE_LEN_NONCE: &[u8] = b"AEAD Resp Header Len IV";
const KDF_RESPONSE_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_RESPONSE_NONCE: &[u8] = b"AEAD Resp Header IV";
const VMESS_UUID_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Security {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl Security {
    fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(ProxyError::Unsupported(format!(
                "unsupported VMess cipher `{other}`; supported ciphers are auto, aes-128-gcm, and chacha20-poly1305"
            ))),
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Aes128Gcm => 0x03,
            Self::ChaCha20Poly1305 => 0x04,
        }
    }

    fn seal(
        self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        additional_data: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Aes128Gcm => seal_aes(key, nonce, additional_data, plaintext),
            Self::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&chacha_key(key))
                    .map_err(|error| protocol(format!("invalid VMess ChaCha20 key: {error}")))?;
                let nonce = chacha20poly1305::Nonce::try_from(nonce.as_slice())
                    .map_err(|_| protocol("invalid VMess ChaCha20 nonce"))?;
                cipher
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: plaintext,
                            aad: additional_data,
                        },
                    )
                    .map_err(|_| protocol("VMess ChaCha20-Poly1305 encryption failed"))
            }
        }
    }

    fn open(
        self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        additional_data: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Aes128Gcm => open_aes(key, nonce, additional_data, ciphertext),
            Self::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&chacha_key(key))
                    .map_err(|error| protocol(format!("invalid VMess ChaCha20 key: {error}")))?;
                let nonce = chacha20poly1305::Nonce::try_from(nonce.as_slice())
                    .map_err(|_| protocol("invalid VMess ChaCha20 nonce"))?;
                cipher
                    .decrypt(
                        &nonce,
                        Payload {
                            msg: ciphertext,
                            aad: additional_data,
                        },
                    )
                    .map_err(|_| protocol("VMess ChaCha20-Poly1305 authentication failed"))
            }
        }
    }
}

fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(key);
    let second = Md5::digest(first);
    let mut result = [0u8; 32];
    result[..16].copy_from_slice(&first);
    result[16..].copy_from_slice(&second);
    result
}

fn seal_aes(
    key: &[u8; 16],
    nonce: &[u8; 12],
    additional_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes128Gcm::new_from_slice(key)
        .map_err(|error| protocol(format!("invalid VMess AES key: {error}")))?;
    let nonce = aes_gcm::Nonce::try_from(nonce.as_slice())
        .map_err(|_| protocol("invalid VMess AES nonce"))?;
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: additional_data,
            },
        )
        .map_err(|_| protocol("VMess AES-128-GCM encryption failed"))
}

fn open_aes(
    key: &[u8; 16],
    nonce: &[u8; 12],
    additional_data: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes128Gcm::new_from_slice(key)
        .map_err(|error| protocol(format!("invalid VMess AES key: {error}")))?;
    let nonce = aes_gcm::Nonce::try_from(nonce.as_slice())
        .map_err(|_| protocol("invalid VMess AES nonce"))?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: additional_data,
            },
        )
        .map_err(|_| protocol("VMess AES-128-GCM authentication failed"))
}

#[derive(Clone)]
struct Session {
    security: Security,
    request_key: [u8; 16],
    request_iv: [u8; 16],
    response_auth: u8,
}

impl Session {
    fn request_chunk_nonce(&self, count: u16) -> [u8; 12] {
        chunk_nonce(&self.request_iv, count)
    }

    fn response_key(&self) -> [u8; 16] {
        let digest = Sha256::digest(self.request_key);
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        key
    }

    fn response_iv(&self) -> [u8; 16] {
        let digest = Sha256::digest(self.request_iv);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&digest[..16]);
        iv
    }

    fn response_chunk_nonce(&self, count: u16) -> [u8; 12] {
        chunk_nonce(&self.response_iv(), count)
    }
}

fn chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect(
    server: &str,
    port: u16,
    uuid: &str,
    cipher: &str,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    websocket: Option<&WsOptions>,
    target: &Target,
    dialer: &Dialer,
    keepalive: bool,
) -> Result<ProxyTransport> {
    let (header, session) = build_request(uuid, cipher, target, COMMAND_TCP)?;
    let mut stream = connect_transport(
        server,
        port,
        tls,
        sni,
        skip_cert_verify,
        websocket,
        dialer,
        keepalive,
    )
    .await?;

    match timeout(HEADER_WRITE_TIMEOUT, stream.write_all(&header)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => {
            return Err(ProxyError::Connect(
                "VMess request header write timed out".to_string(),
            ));
        }
    }

    let (plain, server_side) = tokio::io::duplex(DUPLEX_BUFFER);
    let relay = tokio::spawn(async move {
        if let Err(error) = relay(server_side, stream, session).await {
            tracing::debug!(%error, "VMess stream closed with error");
        }
    });
    Ok(ProxyTransport {
        io: Box::new(plain),
        relay: Some(relay),
    })
}

/// Open a VMess UDP session for one fixed target.
///
/// The request header uses command 0x02. VMess packet mode sends each datagram
/// as exactly one AEAD chunk: the 2-byte chunk length is the ciphertext size
/// (payload plus tag) and there is no separate plaintext length field. This
/// matches v2ray-core's packet-mode `AuthenticationWriter` and sing-vmess,
/// where the chunk boundary itself carries the datagram boundary.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_udp(
    server: &str,
    port: u16,
    uuid: &str,
    cipher: &str,
    tls: bool,
    sni: Option<&str>,
    skip_cert_verify: bool,
    websocket: Option<&WsOptions>,
    target: &Target,
    dialer: &Dialer,
) -> Result<Box<dyn UdpSession>> {
    let (header, session) = build_request(uuid, cipher, target, COMMAND_UDP)?;
    let mut stream = connect_transport(
        server,
        port,
        tls,
        sni,
        skip_cert_verify,
        websocket,
        dialer,
        false,
    )
    .await?;

    match timeout(HEADER_WRITE_TIMEOUT, stream.write_all(&header)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => {
            return Err(ProxyError::Connect(
                "VMess UDP request header write timed out".to_string(),
            ));
        }
    }

    Ok(spawn_udp_session(stream, session))
}

fn spawn_udp_session(stream: BoxedStream, session: Session) -> Box<dyn UdpSession> {
    let (reader, writer) = split(stream);
    let (sender, incoming) = mpsc::channel(UDP_CHANNEL_CAPACITY);
    let task = tokio::spawn(read_udp_frames(reader, session.clone(), sender));
    Box::new(VmessUdpSession {
        writer,
        session,
        request_count: 0,
        incoming,
        task,
    })
}

struct VmessUdpSession {
    writer: WriteHalf<BoxedStream>,
    session: Session,
    request_count: u16,
    incoming: mpsc::Receiver<Result<Vec<u8>>>,
    task: JoinHandle<()>,
}

#[async_trait]
impl UdpSession for VmessUdpSession {
    async fn send(&mut self, payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return Err(protocol(
                "VMess UDP cannot encode an empty datagram; an empty chunk ends the session",
            ));
        }
        if payload.len() > MAX_VMESS_UDP_PAYLOAD {
            return Err(protocol(format!(
                "VMess UDP payload is {} bytes, maximum is {MAX_VMESS_UDP_PAYLOAD}",
                payload.len()
            )));
        }

        let nonce = self.session.request_chunk_nonce(self.request_count);
        let write = write_chunk(
            &mut self.writer,
            self.session.security,
            &self.session.request_key,
            &nonce,
            payload,
        );
        timeout(UDP_WRITE_TIMEOUT, write)
            .await
            .map_err(|_| ProxyError::Timeout("VMess UDP write timed out".to_string()))??;
        self.request_count = self
            .request_count
            .checked_add(1)
            .ok_or_else(|| protocol("VMess UDP request chunk counter exhausted"))?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        match self.incoming.recv().await {
            Some(result) => result,
            None => Err(protocol("VMess UDP session closed")),
        }
    }
}

impl Drop for VmessUdpSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_udp_frames<R>(mut reader: R, session: Session, sender: mpsc::Sender<Result<Vec<u8>>>)
where
    R: AsyncRead + Unpin,
{
    if let Err(error) = read_response_header(&mut reader, &session).await {
        let _ = sender.send(Err(error)).await;
        return;
    }

    let response_key = session.response_key();
    let mut count = 0u16;
    loop {
        let nonce = session.response_chunk_nonce(count);
        match read_chunk(&mut reader, session.security, &response_key, &nonce).await {
            Ok(Some(payload)) => {
                if payload.len() > MAX_UDP_DATAGRAM {
                    let _ = sender
                        .send(Err(protocol(format!(
                            "VMess UDP reply is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
                            payload.len()
                        ))))
                        .await;
                    return;
                }
                if sender.send(Ok(payload)).await.is_err() {
                    return;
                }
            }
            // A zero-length chunk is the VMess stream terminator, not a
            // zero-length datagram, which the protocol cannot represent.
            Ok(None) => return,
            Err(error) => {
                let _ = sender.send(Err(error)).await;
                return;
            }
        }
        count = match count.checked_add(1) {
            Some(count) => count,
            None => {
                let _ = sender
                    .send(Err(protocol("VMess UDP response chunk counter exhausted")))
                    .await;
                return;
            }
        };
    }
}

fn build_request(
    uuid: &str,
    cipher: &str,
    target: &Target,
    command: u8,
) -> Result<(Vec<u8>, Session)> {
    let uuid =
        Uuid::parse_str(uuid).map_err(|error| protocol(format!("invalid VMess UUID: {error}")))?;
    let security = Security::parse(cipher)?;
    let cmd_key = cmd_key(uuid.as_bytes());

    let mut random = [0u8; 33];
    rand::rngs::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|error| protocol(format!("failed to generate VMess session: {error}")))?;
    let mut request_iv = [0u8; 16];
    request_iv.copy_from_slice(&random[..16]);
    let mut request_key = [0u8; 16];
    request_key.copy_from_slice(&random[16..32]);
    let response_auth = random[32];

    let mut header = Vec::with_capacity(64);
    header.push(0x01); // version
    header.extend_from_slice(&request_iv);
    header.extend_from_slice(&request_key);
    header.push(response_auth);
    header.push(0x01); // standard chunked stream
    header.push(security.code()); // zero padding length in the high nibble
    header.push(0x00); // reserved
    header.push(command);
    encode_port_then_addr(target, &mut header)?;
    let checksum = fnv1a(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    let session = Session {
        security,
        request_key,
        request_iv,
        response_auth,
    };
    let sealed = seal_request_header(cmd_key, &header)?;
    Ok((sealed, session))
}

fn cmd_key(uuid: &[u8]) -> [u8; 16] {
    let mut input = Vec::with_capacity(uuid.len() + VMESS_UUID_SUFFIX.len());
    input.extend_from_slice(uuid);
    input.extend_from_slice(VMESS_UUID_SUFFIX);
    Md5::digest(input).into()
}

fn seal_request_header(cmd_key: [u8; 16], header: &[u8]) -> Result<Vec<u8>> {
    if header.len() > u16::MAX as usize {
        return Err(protocol("VMess request header is too large"));
    }

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| protocol(format!("system clock error: {error}")))?
        .as_secs();
    let mut auth_plain = [0u8; 16];
    auth_plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    rand::rngs::OsRng
        .try_fill_bytes(&mut auth_plain[8..12])
        .map_err(|error| protocol(format!("failed to generate VMess auth id: {error}")))?;
    let checksum = crc32(&auth_plain[..12]);
    auth_plain[12..].copy_from_slice(&checksum.to_be_bytes());

    let auth_key = kdf16(&cmd_key, &[KDF_AUTH_ID]);
    let auth_id = encrypt_block(&auth_key, &auth_plain)?;

    let mut connection_nonce = [0u8; 8];
    rand::rngs::OsRng
        .try_fill_bytes(&mut connection_nonce)
        .map_err(|error| {
            protocol(format!(
                "failed to generate VMess connection nonce: {error}"
            ))
        })?;
    let auth_id_slice = &auth_id[..];
    let nonce_slice = &connection_nonce[..];

    let length_key = kdf16(&cmd_key, &[KDF_HEADER_LEN_KEY, auth_id_slice, nonce_slice]);
    let length_nonce = kdf12(
        &cmd_key,
        &[KDF_HEADER_LEN_NONCE, auth_id_slice, nonce_slice],
    );
    let length = (header.len() as u16).to_be_bytes();
    let encrypted_length = seal_aes(&length_key, &length_nonce, auth_id_slice, &length)?;

    let header_key = kdf16(&cmd_key, &[KDF_HEADER_KEY, auth_id_slice, nonce_slice]);
    let header_nonce = kdf12(&cmd_key, &[KDF_HEADER_NONCE, auth_id_slice, nonce_slice]);
    let encrypted_header = seal_aes(&header_key, &header_nonce, auth_id_slice, header)?;

    let mut output = Vec::with_capacity(16 + encrypted_length.len() + 8 + encrypted_header.len());
    output.extend_from_slice(&auth_id);
    output.extend_from_slice(&encrypted_length);
    output.extend_from_slice(&connection_nonce);
    output.extend_from_slice(&encrypted_header);
    Ok(output)
}

fn encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16]> {
    let cipher = Aes128::new_from_slice(key)
        .map_err(|error| protocol(format!("invalid VMess AES auth key: {error}")))?;
    let mut block = aes::Block::from(*block);
    cipher.encrypt_block(&mut block);
    let mut output = [0u8; 16];
    output.copy_from_slice(&block);
    Ok(output)
}

#[cfg(test)]
fn decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16]> {
    let cipher = Aes128::new_from_slice(key)
        .map_err(|error| protocol(format!("invalid VMess AES auth key: {error}")))?;
    let mut block = aes::Block::from(*block);
    cipher.decrypt_block(&mut block);
    let mut output = [0u8; 16];
    output.copy_from_slice(&block);
    Ok(output)
}

async fn relay(
    server_side: tokio::io::DuplexStream,
    stream: BoxedStream,
    session: Session,
) -> Result<()> {
    let (mut plain_read, mut plain_write) = split(server_side);
    let (mut remote_read, mut remote_write) = split(stream);

    let uplink = async {
        let mut buffer = vec![0u8; MAX_WRITE_CHUNK];
        let mut count = 0u16;
        loop {
            let read = plain_read.read(&mut buffer).await?;
            if read == 0 {
                write_chunk(
                    &mut remote_write,
                    session.security,
                    &session.request_key,
                    &session.request_chunk_nonce(count),
                    &[],
                )
                .await?;
                remote_write.shutdown().await?;
                return Ok::<(), ProxyError>(());
            }
            write_chunk(
                &mut remote_write,
                session.security,
                &session.request_key,
                &session.request_chunk_nonce(count),
                &buffer[..read],
            )
            .await?;
            count = count
                .checked_add(1)
                .ok_or_else(|| protocol("VMess request chunk counter exhausted"))?;
        }
    };

    let downlink = async {
        read_response_header(&mut remote_read, &session).await?;
        let response_key = session.response_key();
        let mut count = 0u16;
        loop {
            let nonce = session.response_chunk_nonce(count);
            let Some(payload) =
                read_chunk(&mut remote_read, session.security, &response_key, &nonce).await?
            else {
                plain_write.shutdown().await?;
                return Ok::<(), ProxyError>(());
            };
            if !payload.is_empty() {
                plain_write.write_all(&payload).await?;
            }
            count = count
                .checked_add(1)
                .ok_or_else(|| protocol("VMess response chunk counter exhausted"))?;
        }
    };

    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

async fn write_chunk<W>(
    writer: &mut W,
    security: Security,
    key: &[u8; 16],
    nonce: &[u8; 12],
    payload: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let ciphertext = security.seal(key, nonce, &[], payload)?;
    let length =
        u16::try_from(ciphertext.len()).map_err(|_| protocol("VMess chunk is too large"))?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(&ciphertext).await?;
    Ok(())
}

async fn read_chunk<R>(
    reader: &mut R,
    security: Security,
    key: &[u8; 16],
    nonce: &[u8; 12],
) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut length = [0u8; 2];
    match reader.read_exact(&mut length).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 {
        return Ok(None);
    }
    if !(16..=MAX_READ_CHUNK).contains(&length) {
        return Err(protocol(format!("invalid VMess chunk length {length}")));
    }
    let mut ciphertext = vec![0u8; length];
    reader.read_exact(&mut ciphertext).await?;
    let plaintext = security.open(key, nonce, &[], &ciphertext)?;
    if plaintext.is_empty() {
        Ok(None)
    } else {
        Ok(Some(plaintext))
    }
}

async fn read_response_header<R>(reader: &mut R, session: &Session) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let response_key = session.response_key();
    let response_iv = session.response_iv();

    let length_key = kdf16(&response_key, &[KDF_RESPONSE_LEN_KEY]);
    let length_nonce = kdf12(&response_iv, &[KDF_RESPONSE_LEN_NONCE]);
    let mut encrypted_length = [0u8; 18];
    reader.read_exact(&mut encrypted_length).await?;
    let decrypted_length = open_aes(&length_key, &length_nonce, &[], &encrypted_length)?;
    if decrypted_length.len() != 2 {
        return Err(protocol("VMess response length has an invalid size"));
    }
    let length = u16::from_be_bytes([decrypted_length[0], decrypted_length[1]]) as usize;
    if length > MAX_RESPONSE_HEADER {
        return Err(protocol(format!(
            "VMess response header length {length} exceeds {MAX_RESPONSE_HEADER}"
        )));
    }

    let header_key = kdf16(&response_key, &[KDF_RESPONSE_KEY]);
    let header_nonce = kdf12(&response_iv, &[KDF_RESPONSE_NONCE]);
    let mut encrypted_header = vec![0u8; length + 16];
    reader.read_exact(&mut encrypted_header).await?;
    let header = open_aes(&header_key, &header_nonce, &[], &encrypted_header)?;
    if header.len() < 4 {
        return Err(protocol("VMess response header is too short"));
    }
    if header[0] != session.response_auth {
        return Err(protocol("VMess response authentication byte did not match"));
    }
    let command_length = header[3] as usize;
    if header.len() < 4 + command_length {
        return Err(protocol("VMess response command is truncated"));
    }
    Ok(())
}

fn kdf16(key: &[u8; 16], path: &[&[u8]]) -> [u8; 16] {
    let digest = kdf(key, path);
    let mut output = [0u8; 16];
    output.copy_from_slice(&digest[..16]);
    output
}

fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let digest = kdf(key, path);
    let mut output = [0u8; 12];
    output.copy_from_slice(&digest[..12]);
    output
}

fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys = Vec::with_capacity(path.len() + 1);
    keys.push(KDF_SALT);
    keys.extend_from_slice(path);
    nested_hmac(&keys, key)
}

/// Reproduce v2ray's nested-HMAC KDF.
///
/// The outermost HMAC uses the final path component as its key and the
/// previous KDF stage as its hash function. This cannot be expressed with the
/// usual `Hmac<Sha256>` type, so the construction is implemented directly.
fn nested_hmac(keys: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((key, inner_keys)) = keys.split_last() else {
        return Sha256::digest(data).into();
    };
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        let digest = nested_hmac(inner_keys, key);
        block[..digest.len()].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(block.len() + data.len());
    inner.extend(block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);
    let inner_digest = nested_hmac(inner_keys, &inner);

    let mut outer = Vec::with_capacity(block.len() + inner_digest.len());
    outer.extend(block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_digest);
    nested_hmac(inner_keys, &outer)
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for byte in data {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn protocol(message: impl Into<String>) -> ProxyError {
    ProxyError::Protocol(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TargetHost;

    fn sample_target() -> Target {
        Target::new(TargetHost::Domain("example.invalid".to_string()), 443).expect("target")
    }

    #[test]
    fn matches_vmess_kdf_vector() {
        let digest = kdf(
            b"Demo Key for KDF Value Test",
            &[
                b"Demo Path for KDF Value Test",
                b"Demo Path for KDF Value Test2",
                b"Demo Path for KDF Value Test3",
            ],
        );
        assert_eq!(
            hex::encode(digest),
            "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
        );
    }

    fn decode_request_header(sealed: &[u8], cmd_key: [u8; 16]) -> Vec<u8> {
        let mut auth_id = [0u8; 16];
        auth_id.copy_from_slice(&sealed[..16]);
        let auth_plain =
            decrypt_block(&kdf16(&cmd_key, &[KDF_AUTH_ID]), &auth_id).expect("decrypt auth id");
        assert_eq!(
            u32::from_be_bytes([
                auth_plain[12],
                auth_plain[13],
                auth_plain[14],
                auth_plain[15],
            ]),
            crc32(&auth_plain[..12])
        );
        let timestamp = u64::from_be_bytes(auth_plain[..8].try_into().expect("timestamp"));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        assert!(timestamp.abs_diff(now) < 120);

        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&sealed[34..42]);
        let length = open_aes(
            &kdf16(&cmd_key, &[KDF_HEADER_LEN_KEY, &auth_id, &nonce]),
            &kdf12(&cmd_key, &[KDF_HEADER_LEN_NONCE, &auth_id, &nonce]),
            &auth_id,
            &sealed[16..34],
        )
        .expect("decrypt length");
        let header_len = u16::from_be_bytes([length[0], length[1]]) as usize;
        open_aes(
            &kdf16(&cmd_key, &[KDF_HEADER_KEY, &auth_id, &nonce]),
            &kdf12(&cmd_key, &[KDF_HEADER_NONCE, &auth_id, &nonce]),
            &auth_id,
            &sealed[42..42 + header_len + 16],
        )
        .expect("decrypt header")
    }

    fn encode_response_header(session: &Session, header: &[u8]) -> Vec<u8> {
        let response_key = session.response_key();
        let response_iv = session.response_iv();
        let encrypted_header = seal_aes(
            &kdf16(&response_key, &[KDF_RESPONSE_KEY]),
            &kdf12(&response_iv, &[KDF_RESPONSE_NONCE]),
            &[],
            header,
        )
        .expect("header");
        let encrypted_length = seal_aes(
            &kdf16(&response_key, &[KDF_RESPONSE_LEN_KEY]),
            &kdf12(&response_iv, &[KDF_RESPONSE_LEN_NONCE]),
            &[],
            &(header.len() as u16).to_be_bytes(),
        )
        .expect("length");
        let mut wire = Vec::new();
        wire.extend_from_slice(&encrypted_length);
        wire.extend_from_slice(&encrypted_header);
        wire
    }

    #[test]
    fn request_header_round_trips_with_reference_decoder() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let target = sample_target();
        let (sealed, session) = build_request(uuid, "auto", &target, COMMAND_TCP).expect("request");
        let cmd_key = cmd_key(Uuid::parse_str(uuid).expect("uuid").as_bytes());
        let header = decode_request_header(&sealed, cmd_key);

        assert_eq!(header[0], 0x01);
        assert_eq!(&header[1..17], &session.request_iv);
        assert_eq!(&header[17..33], &session.request_key);
        assert_eq!(header[33], session.response_auth);
        assert_eq!(header[34], 0x01);
        assert_eq!(header[35], Security::Aes128Gcm.code());
        assert_eq!(header[36], 0x00);
        assert_eq!(header[37], COMMAND_TCP);
        assert_eq!(&header[38..40], &443u16.to_be_bytes());
        assert_eq!(header[40], 0x02);
        assert_eq!(header[41], "example.invalid".len() as u8);
        assert_eq!(&header[42..57], b"example.invalid");
        let checksum_at = header.len() - 4;
        let checksum =
            u32::from_be_bytes(header[checksum_at..].try_into().expect("checksum bytes"));
        assert_eq!(checksum, fnv1a(&header[..checksum_at]));
    }

    #[test]
    fn udp_request_header_encodes_command_and_target() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let cmd_key = cmd_key(Uuid::parse_str(uuid).expect("uuid").as_bytes());
        let targets = [
            Target::new(TargetHost::Domain("example.invalid".to_string()), 443)
                .expect("domain target"),
            Target::new(
                TargetHost::Ip("127.0.0.1".parse().expect("IPv4 address")),
                53,
            )
            .expect("IPv4 target"),
            Target::new(
                TargetHost::Ip("2001:db8::1".parse().expect("IPv6 address")),
                123,
            )
            .expect("IPv6 target"),
        ];

        for target in targets {
            let (sealed, session) =
                build_request(uuid, "chacha20-poly1305", &target, COMMAND_UDP).expect("request");
            let header = decode_request_header(&sealed, cmd_key);

            assert_eq!(header[0], 0x01);
            assert_eq!(&header[1..17], &session.request_iv);
            assert_eq!(&header[17..33], &session.request_key);
            assert_eq!(header[33], session.response_auth);
            assert_eq!(header[34], 0x01);
            assert_eq!(header[35], Security::ChaCha20Poly1305.code());
            assert_eq!(header[36], 0x00);
            assert_eq!(header[37], COMMAND_UDP);
            assert_eq!(&header[38..40], &target.port.to_be_bytes());

            match &target.host {
                TargetHost::Domain(domain) => {
                    assert_eq!(header[40], 0x02);
                    assert_eq!(header[41] as usize, domain.len());
                    assert_eq!(&header[42..42 + domain.len()], domain.as_bytes());
                    assert_eq!(header.len(), 42 + domain.len() + 4);
                }
                TargetHost::Ip(std::net::IpAddr::V4(ip)) => {
                    assert_eq!(header[40], 0x01);
                    assert_eq!(&header[41..45], &ip.octets());
                    assert_eq!(header.len(), 41 + 4 + 4);
                }
                TargetHost::Ip(std::net::IpAddr::V6(ip)) => {
                    assert_eq!(header[40], 0x03);
                    assert_eq!(&header[41..57], &ip.octets());
                    assert_eq!(header.len(), 41 + 16 + 4);
                }
            }

            let checksum_at = header.len() - 4;
            let checksum =
                u32::from_be_bytes(header[checksum_at..].try_into().expect("checksum bytes"));
            assert_eq!(checksum, fnv1a(&header[..checksum_at]));
        }
    }

    #[test]
    fn udp_packets_use_one_aead_chunk_per_datagram() {
        for (name, security) in [
            ("aes-128-gcm", Security::Aes128Gcm),
            ("chacha20-poly1305", Security::ChaCha20Poly1305),
        ] {
            let (_, session) = build_request(
                "00000000-0000-0000-0000-000000000001",
                name,
                &sample_target(),
                COMMAND_UDP,
            )
            .expect("request");
            let payload = b"vmess udp payload";
            let nonce = session.request_chunk_nonce(0);
            let ciphertext = session
                .security
                .seal(&session.request_key, &nonce, &[], payload)
                .expect("seal");

            // One datagram is one chunk: no extra plaintext length prefix.
            let mut wire = Vec::new();
            wire.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
            wire.extend_from_slice(&ciphertext);
            assert_eq!(
                u16::from_be_bytes([wire[0], wire[1]]) as usize,
                payload.len() + VMESS_CHUNK_TAG_LEN
            );
            assert_eq!(wire.len(), 2 + payload.len() + VMESS_CHUNK_TAG_LEN);

            let mut reader = wire.as_slice();
            let decoded = tokio_test_read_chunk(&mut reader, security, &session, 0)
                .expect("read")
                .expect("payload");
            assert_eq!(decoded, payload);
            assert!(reader.is_empty());
        }
    }

    #[tokio::test]
    async fn udp_session_sends_and_receives_datagrams() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let (_, session) = build_request(
            "00000000-0000-0000-0000-000000000002",
            "aes-128-gcm",
            &sample_target(),
            COMMAND_UDP,
        )
        .expect("request");
        let server_session = session.clone();
        let server_task = tokio::spawn(async move {
            let header = [server_session.response_auth, 0x01, 0x00, 0x00];
            server
                .write_all(&encode_response_header(&server_session, &header))
                .await
                .expect("response header");

            let payloads: [&[u8]; 3] = [b"one", b"two", b"three"];
            for (count, payload) in payloads.into_iter().enumerate() {
                let count = u16::try_from(count).expect("count");
                let request = read_chunk(
                    &mut server,
                    server_session.security,
                    &server_session.request_key,
                    &server_session.request_chunk_nonce(count),
                )
                .await
                .expect("read request")
                .expect("request payload");
                assert_eq!(request, payload);

                write_chunk(
                    &mut server,
                    server_session.security,
                    &server_session.response_key(),
                    &server_session.response_chunk_nonce(count),
                    &request,
                )
                .await
                .expect("write response");
            }
        });

        let mut session = spawn_udp_session(Box::new(client), session);
        let payloads: [&[u8]; 3] = [b"one", b"two", b"three"];
        for payload in payloads {
            session.send(payload).await.expect("send");
            let reply = timeout(Duration::from_secs(1), session.recv())
                .await
                .expect("recv timeout")
                .expect("recv");
            assert_eq!(reply, payload);
        }
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn udp_session_rejects_empty_and_oversized_payloads() {
        let (client, _server) = tokio::io::duplex(1024);
        let (_, session) = build_request(
            "00000000-0000-0000-0000-000000000003",
            "aes-128-gcm",
            &sample_target(),
            COMMAND_UDP,
        )
        .expect("request");
        let mut session = spawn_udp_session(Box::new(client), session);

        let error = session.send(&[]).await.expect_err("empty datagram");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");

        let oversized = vec![0u8; MAX_VMESS_UDP_PAYLOAD + 1];
        let error = session
            .send(&oversized)
            .await
            .expect_err("oversized datagram");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
        assert!(error.to_string().contains("maximum"));
    }

    #[test]
    fn udp_frame_reads_reject_invalid_lengths() {
        let (_, session) = build_request(
            "00000000-0000-0000-0000-000000000004",
            "aes-128-gcm",
            &sample_target(),
            COMMAND_UDP,
        )
        .expect("request");
        let response_key = session.response_key();
        let nonce = session.response_chunk_nonce(0);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        runtime.block_on(async {
            // A zero-length chunk terminates the packet stream.
            let mut reader = [0u8, 0u8].as_slice();
            let result = read_chunk(&mut reader, session.security, &response_key, &nonce).await;
            assert!(matches!(result, Ok(None)), "{result:?}");

            // A chunk shorter than the authentication tag is malformed.
            let mut reader = [0u8, 15u8].as_slice();
            let result = read_chunk(&mut reader, session.security, &response_key, &nonce).await;
            assert!(matches!(result, Err(ProxyError::Protocol(_))), "{result:?}");

            // Truncated ciphertext must fail without panicking.
            let mut reader = [0xffu8, 0xffu8].as_slice();
            let result = read_chunk(&mut reader, session.security, &response_key, &nonce).await;
            assert!(matches!(result, Err(ProxyError::Io(_))), "{result:?}");
        });
    }

    #[test]
    fn request_chunks_round_trip_with_both_ciphers() {
        for (name, security) in [
            ("aes-128-gcm", Security::Aes128Gcm),
            ("chacha20-poly1305", Security::ChaCha20Poly1305),
        ] {
            let (_, session) = build_request(
                "00000000-0000-0000-0000-000000000001",
                name,
                &sample_target(),
                COMMAND_TCP,
            )
            .expect("request");
            let mut wire = Vec::new();
            let nonce = session.request_chunk_nonce(0);
            let ciphertext = session
                .security
                .seal(&session.request_key, &nonce, &[], b"payload")
                .expect("seal");
            wire.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
            wire.extend_from_slice(&ciphertext);
            let mut reader = wire.as_slice();
            let payload = tokio_test_read_chunk(&mut reader, security, &session, 0)
                .expect("read")
                .expect("payload");
            assert_eq!(payload, b"payload");
        }
    }

    #[test]
    fn response_header_round_trips() {
        let session = Session {
            security: Security::Aes128Gcm,
            request_key: [7u8; 16],
            request_iv: [9u8; 16],
            response_auth: 0x42,
        };
        let wire = encode_response_header(&session, &[0x42, 0x01, 0x00, 0x00]);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime
            .block_on(async {
                let mut reader = wire.as_slice();
                read_response_header(&mut reader, &session).await
            })
            .expect("response header");
    }

    fn tokio_test_read_chunk(
        reader: &mut &[u8],
        security: Security,
        session: &Session,
        count: u16,
    ) -> Result<Option<Vec<u8>>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            read_chunk(
                reader,
                security,
                &session.request_key,
                &session.request_chunk_nonce(count),
            )
            .await
        })
    }
}
