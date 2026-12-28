//! XUDP on a dedicated VLESS mux connection with session ID zero.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::address::encode_port_then_addr;
use crate::error::{ProxyError, Result};
use crate::target::{Target, TargetHost};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEPALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const UDP: u8 = 2;
const BASE_HEADER: usize = 4;
// Session ID, status, option, network, port, address type and an IPv6 address.
const MAX_REPLY_META: usize = BASE_HEADER + 1 + 2 + 1 + 16;

pub(super) struct Encoder {
    pub(super) peer: SocketAddr,
    metadata: Vec<u8>,
}

impl Encoder {
    pub(super) fn new(peer: SocketAddr) -> Result<Self> {
        let target = Target::new(TargetHost::Ip(peer.ip().to_canonical()), peer.port())?;
        let mut metadata = vec![0, 0, 0, 0, NEW, DATA, UDP];
        encode_port_then_addr(&target, &mut metadata)?;
        let length = (metadata.len() - 2) as u16;
        metadata[..2].copy_from_slice(&length.to_be_bytes());
        Ok(Self { peer, metadata })
    }

    pub(super) fn begin_datagram(&mut self, frame: &mut Vec<u8>, length: u16) -> Result<()> {
        if length == 0 {
            return Err(ProxyError::Unsupported(
                "the mihomo XUDP listener discards empty datagrams [vless-xudp-empty]".into(),
            ));
        }
        frame.extend_from_slice(&self.metadata);
        self.metadata[4] = KEEP;
        Ok(())
    }
}

fn invalid(reason: &str) -> ProxyError {
    ProxyError::Protocol(format!("{reason} [vless-xudp-frame]"))
}

/// Returns true when a two-byte length and its datagram follow the metadata.
pub(super) async fn read_metadata(
    reader: &mut (impl AsyncRead + Unpin),
    peer: SocketAddr,
) -> Result<bool> {
    let length = usize::from(reader.read_u16().await?);
    if !(BASE_HEADER..=MAX_REPLY_META).contains(&length) {
        return Err(invalid("invalid XUDP reply metadata length"));
    }
    let mut header = [0; MAX_REPLY_META];
    reader.read_exact(&mut header[..length]).await?;
    if header[..2] != [0, 0] {
        return Err(invalid("unexpected XUDP session ID"));
    }
    // Only a fully read terminal refusal (session zero, status END, option
    // exactly ERROR, length four) is the known peer error. Clean END, mixed
    // flags, extra metadata and malformed frames stay generic protocol errors.
    if header[3] & ERROR != 0 {
        if header[2] == END && header[3] == ERROR && length == BASE_HEADER {
            return Err(ProxyError::XudpPeerError);
        }
        return Err(ProxyError::Protocol(
            "XUDP peer reported an error [vless-xudp-closed]".into(),
        ));
    }
    if header[2] == END {
        return Err(ProxyError::Protocol(
            "XUDP peer ended the session [vless-xudp-closed]".into(),
        ));
    }
    match (header[2], header[3]) {
        (KEEPALIVE, 0) if length == BASE_HEADER => Ok(false),
        (KEEP, option @ (0 | DATA)) => {
            if length > BASE_HEADER {
                check_source(&header[BASE_HEADER..length], peer)?;
            }
            Ok(option == DATA)
        }
        _ => Err(invalid("unexpected XUDP reply status or option")),
    }
}

fn check_source(metadata: &[u8], peer: SocketAddr) -> Result<()> {
    let [UDP, high, low, kind, address @ ..] = metadata else {
        return Err(invalid("invalid XUDP reply network or address"));
    };
    let ip = match (*kind, address) {
        (1, &[a, b, c, d]) => IpAddr::from([a, b, c, d]),
        (3, bytes) => IpAddr::from(
            <[u8; 16]>::try_from(bytes).map_err(|_| invalid("invalid XUDP IPv6 reply address"))?,
        ),
        _ => return Err(invalid("invalid XUDP reply address")),
    };
    if ip.to_canonical() != peer.ip().to_canonical()
        || u16::from_be_bytes([*high, *low]) != peer.port()
    {
        return Err(invalid(
            "XUDP reply source differs from the flow destination",
        ));
    }
    Ok(())
}
