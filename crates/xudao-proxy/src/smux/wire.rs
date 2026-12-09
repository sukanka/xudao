//! Wire formats: MetaCubeX/sing-mux protocol.go and padding.go, and
//! xtaci/smux frame.go (version 1).

use std::io;

use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) const SYN: u8 = 0;
pub(super) const FIN: u8 = 1;
pub(super) const PSH: u8 = 2;
pub(super) const NOP: u8 = 3;
pub(super) const MAX_PAYLOAD: usize = 32 * 1024;

const VERSION: u8 = 1;
const HEADER_LEN: usize = 8;
const PADDED_RECORDS: u8 = 16;

pub(super) fn session_header(padding: bool) -> Vec<u8> {
    if !padding {
        return vec![0, 0]; // sing-mux v0, protocol smux
    }
    let mut header = vec![1, 0, 1]; // sing-mux v1, protocol smux, padding enabled
    let padding_len = padding_len();
    header.extend_from_slice(&padding_len.to_be_bytes());
    header.resize(header.len() + usize::from(padding_len), 0);
    header
}

pub(super) fn frame(out: &mut Vec<u8>, command: u8, id: u32, payload: &[u8]) {
    out.extend_from_slice(&[VERSION, command]);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(payload);
}

pub(super) async fn write_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    scratch: &mut Vec<u8>,
    padded_records: &mut u8,
    bytes: &[u8],
) -> io::Result<()> {
    if *padded_records == 0 {
        writer.write_all(bytes).await?;
    } else {
        *padded_records -= 1;
        let padding_len = padding_len();
        scratch.clear();
        scratch.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        scratch.extend_from_slice(&padding_len.to_be_bytes());
        scratch.extend_from_slice(bytes);
        scratch.resize(scratch.len() + usize::from(padding_len), 0);
        writer.write_all(scratch).await?;
    }
    writer.flush().await
}

pub(super) fn records(padding: bool) -> u8 {
    if padding { PADDED_RECORDS } else { 0 }
}

fn padding_len() -> u16 {
    rand::thread_rng().gen_range(256..768)
}

pub(super) struct Reader<R> {
    io: R,
    records: u8,
    remaining: usize,
    padding: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub(super) fn new(io: R, padding: bool) -> Self {
        Self {
            io,
            records: records(padding),
            remaining: 0,
            padding: 0,
        }
    }

    pub(super) async fn header(&mut self) -> io::Result<(u8, u32, usize)> {
        let mut header = [0; HEADER_LEN];
        self.read_exact(&mut header).await?;
        let command = header[1];
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let id = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if header[0] != VERSION
            || !matches!(command, SYN | FIN | PSH | NOP)
            || (command != PSH && length != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid smux v1 frame",
            ));
        }
        Ok((command, id, length))
    }

    pub(super) async fn skip(&mut self, mut length: usize) -> io::Result<()> {
        let mut scratch = [0; 1024];
        while length > 0 {
            let take = length.min(scratch.len());
            self.read_exact(&mut scratch[..take]).await?;
            length -= take;
        }
        Ok(())
    }

    pub(super) async fn read_exact(&mut self, mut output: &mut [u8]) -> io::Result<()> {
        while !output.is_empty() {
            if self.remaining == 0 {
                if self.padding > 0 {
                    let mut scratch = [0; 1024];
                    while self.padding > 0 {
                        let take = self.padding.min(scratch.len());
                        self.io.read_exact(&mut scratch[..take]).await?;
                        self.padding -= take;
                    }
                }
                if self.records == 0 {
                    self.io.read_exact(output).await?;
                    return Ok(());
                }
                self.remaining = usize::from(self.io.read_u16().await?);
                self.padding = usize::from(self.io.read_u16().await?);
                self.records -= 1;
                continue;
            }
            let take = output.len().min(self.remaining);
            self.io.read_exact(&mut output[..take]).await?;
            self.remaining -= take;
            output = &mut output[take..];
        }
        Ok(())
    }
}
