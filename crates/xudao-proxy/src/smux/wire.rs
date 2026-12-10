//! Wire formats: MetaCubeX/sing-mux protocol.go and padding.go, and
//! xtaci/smux frame.go (version 1).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub(super) const SYN: u8 = 0;
pub(super) const FIN: u8 = 1;
pub(super) const PSH: u8 = 2;
pub(super) const NOP: u8 = 3;
pub(super) const MAX_PAYLOAD: usize = 32 * 1024;

const VERSION: u8 = 1;
const HEADER_LEN: usize = 8;
const PADDED_RECORDS: u8 = 16;

pub(super) fn session_header(protocol: u8, padding: bool) -> Vec<u8> {
    if !padding {
        return vec![0, protocol];
    }
    let mut header = vec![1, protocol, 1]; // sing-mux v1 with padding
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
        build_record(scratch, bytes);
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

fn build_record(record: &mut Vec<u8>, bytes: &[u8]) {
    let padding_len = padding_len();
    record.clear();
    record.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    record.extend_from_slice(&padding_len.to_be_bytes());
    record.extend_from_slice(bytes);
    record.resize(record.len() + usize::from(padding_len), 0);
}

pub(super) struct Reader<R> {
    io: R,
    records: u8,
    header: [u8; 4],
    header_read: usize,
    remaining: usize,
    padding: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub(super) fn new(io: R, padding: bool) -> Self {
        Self {
            io,
            records: records(padding),
            header: [0; 4],
            header_read: 0,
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

    pub(super) async fn read_exact(&mut self, output: &mut [u8]) -> io::Result<()> {
        AsyncReadExt::read_exact(self, output).await.map(|_| ())
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Reader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..32 {
            if this.remaining > 0 {
                let take = output.remaining().min(this.remaining);
                let mut data = ReadBuf::new(output.initialize_unfilled_to(take));
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut data))?;
                let len = data.filled().len();
                if len == 0 {
                    return Poll::Ready(Err(truncated_record()));
                }
                this.remaining -= len;
                output.advance(len);
                return Poll::Ready(Ok(()));
            }
            if this.padding > 0 {
                let mut scratch = [0; 1024];
                let take = this.padding.min(scratch.len());
                let mut bytes = ReadBuf::new(&mut scratch[..take]);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut bytes))?;
                let len = bytes.filled().len();
                if len == 0 {
                    return Poll::Ready(Err(truncated_record()));
                }
                this.padding -= len;
                continue;
            }
            if this.records == 0 {
                return Pin::new(&mut this.io).poll_read(cx, output);
            }
            let mut header = ReadBuf::new(&mut this.header[this.header_read..]);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut header))?;
            let len = header.filled().len();
            if len == 0 {
                return Poll::Ready(if this.header_read == 0 {
                    Ok(())
                } else {
                    Err(truncated_record())
                });
            }
            this.header_read += len;
            if this.header_read == this.header.len() {
                let [a, b, c, d] = this.header;
                this.remaining = usize::from(u16::from_be_bytes([a, b]));
                this.padding = usize::from(u16::from_be_bytes([c, d]));
                this.header_read = 0;
                this.records -= 1;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

fn truncated_record() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "truncated sing-mux padding record",
    )
}

/// Applies sing-mux padding to the physical byte stream used by HTTP/2.
pub(super) struct Padded<T> {
    reader: Reader<T>,
    records: u8,
    write: Vec<u8>,
    offset: usize,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Padded<T> {
    pub(super) fn new(io: T, padding: bool) -> Self {
        Self {
            reader: Reader::new(io, padding),
            records: records(padding),
            write: Vec::new(),
            offset: 0,
        }
    }

    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.write.len() {
            let len =
                ready!(Pin::new(&mut self.reader.io).poll_write(cx, &self.write[self.offset..]))?;
            if len == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += len;
        }
        self.write.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Padded<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, output)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Padded<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_record(cx))?;
        if this.records == 0 {
            return Pin::new(&mut this.reader.io).poll_write(cx, bytes);
        }
        let len = bytes.len().min(MAX_PAYLOAD);
        if len != 0 {
            build_record(&mut this.write, &bytes[..len]);
            this.records -= 1;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_record(cx))?;
        Pin::new(&mut this.reader.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_record(cx))?;
        Pin::new(&mut this.reader.io).poll_shutdown(cx)
    }
}
