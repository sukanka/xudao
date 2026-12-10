//! Client framing for VLESS XTLS Vision.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, copy_bidirectional};
use tokio::task::JoinHandle;
use tokio::time::{Sleep, sleep};

use super::{DUPLEX_BUFFER, RESPONSE_HEADER_TIMEOUT};
use crate::profile_tls::ProfileTlsStream;

mod tls;

use tls::{ClientTls, ServerHello};

const UUID_LEN: usize = 16;
const FRAME_HEADER_LEN: usize = 5;
const FIRST_HEADER_LEN: usize = UUID_LEN + FRAME_HEADER_LEN;
const FRAME_LIMIT: usize = 8192;
const CONTENT_LIMIT: usize = FRAME_LIMIT - FIRST_HEADER_LEN;
const IO_STEPS_PER_POLL: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Command {
    Continue = 0,
    End = 1,
    Direct = 2,
}

impl TryFrom<u8> for Command {
    type Error = io::Error;

    fn try_from(value: u8) -> io::Result<Self> {
        match value {
            0 => Ok(Self::Continue),
            1 => Ok(Self::End),
            2 => Ok(Self::Direct),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown VLESS Vision padding command {value} [vless-vision-frame]"),
            )),
        }
    }
}

/// Put the first padding frame with the VLESS header in the same TLS write.
/// An empty Continue frame lets the peer open a server-first connection
/// while preserving the shape of the first encrypted write.
pub(super) fn append_initial_frame(request: &mut Vec<u8>, uuid: &[u8; UUID_LEN]) {
    append_frame(request, Some(uuid), Command::Continue, &[], true);
}

pub(super) fn relay(tls: ProfileTlsStream, uuid: [u8; UUID_LEN]) -> VisionRelay {
    let (io, mut local) = tokio::io::duplex(DUPLEX_BUFFER);
    let mut remote = VisionStream::new(tls, uuid);
    let task = tokio::spawn(async move {
        if let Err(error) = copy_bidirectional(&mut local, &mut remote).await {
            tracing::debug!(%error, "VLESS Vision stream closed with error");
        }
    });
    VisionRelay { io, task }
}

pub(super) struct VisionRelay {
    io: DuplexStream,
    task: JoinHandle<()>,
}

impl AsyncRead for VisionRelay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, output)
    }
}

impl AsyncWrite for VisionRelay {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl Drop for VisionRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// Padding layout and size distribution adapted from shoes 0.3.2.
// See third_party/vless-vision for the source and MIT license.
fn append_frame(
    output: &mut Vec<u8>,
    uuid: Option<&[u8; UUID_LEN]>,
    command: Command,
    content: &[u8],
    long_padding: bool,
) {
    let mut rng = rand::thread_rng();
    let padding = if long_padding && content.len() < 900 {
        900 - content.len() + rng.gen_range(0..500)
    } else {
        rng.gen_range(0..256)
    }
    .min(CONTENT_LIMIT.saturating_sub(content.len()));

    if let Some(uuid) = uuid {
        output.extend_from_slice(uuid);
    }
    output.push(command as u8);
    output.extend_from_slice(&(content.len() as u16).to_be_bytes());
    output.extend_from_slice(&(padding as u16).to_be_bytes());
    output.extend_from_slice(content);
    output.resize(output.len() + padding, 0);
}

#[derive(Clone, Copy)]
enum ReadPhase {
    Response {
        filled: usize,
    },
    Addons {
        remaining: usize,
    },
    Header {
        filled: usize,
        first: bool,
    },
    Content {
        remaining: usize,
        padding: usize,
        command: Command,
    },
    Padding {
        remaining: usize,
        command: Command,
    },
    Through,
    Closed,
}

/// One bounded frame can be pending in the write direction. The read direction
/// never reads beyond the current field before applying a DIRECT command.
/// Dropping this stream drops the socket and any partially processed frame.
struct VisionStream<S> {
    inner: S,
    uuid: [u8; UUID_LEN],
    response_deadline: Option<Pin<Box<Sleep>>>,
    read_phase: ReadPhase,
    header: [u8; FIRST_HEADER_LEN],
    scratch: [u8; 1024],
    server_hello: ServerHello,
    client_tls: ClientTls,
    pending: Vec<u8>,
    write_offset: usize,
    pending_command: Command,
    write_through: bool,
    write_failed: bool,
}

impl<S> VisionStream<S> {
    fn new(inner: S, uuid: [u8; UUID_LEN]) -> Self {
        Self {
            inner,
            uuid,
            response_deadline: Some(Box::pin(sleep(RESPONSE_HEADER_TIMEOUT))),
            read_phase: ReadPhase::Response { filled: 0 },
            header: [0; FIRST_HEADER_LEN],
            scratch: [0; 1024],
            server_hello: ServerHello::new(),
            client_tls: ClientTls::new(),
            pending: Vec::with_capacity(FRAME_LIMIT),
            write_offset: 0,
            pending_command: Command::Continue,
            write_through: false,
            write_failed: false,
        }
    }
}

trait RawSwitch: AsyncRead + AsyncWrite + Unpin {
    fn enable_raw_read(&mut self) -> io::Result<()>;
    fn enable_raw_write(&mut self) -> io::Result<()>;
}

impl RawSwitch for ProfileTlsStream {
    fn enable_raw_read(&mut self) -> io::Result<()> {
        ProfileTlsStream::enable_raw_read(self)
    }

    fn enable_raw_write(&mut self) -> io::Result<()> {
        ProfileTlsStream::enable_raw_write(self)
    }
}

impl<S: RawSwitch> VisionStream<S> {
    fn poll_padded_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..IO_STEPS_PER_POLL {
            match self.read_phase {
                ReadPhase::Response { filled } => {
                    let read = ready!(poll_read_slice(
                        &mut self.inner,
                        cx,
                        &mut self.header[filled..2],
                    ))?;
                    let filled = filled + require_bytes(read)?;
                    if filled < 2 {
                        self.read_phase = ReadPhase::Response { filled };
                        continue;
                    }
                    if self.header[0] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected VLESS response version",
                        )));
                    }
                    self.read_phase = ReadPhase::Addons {
                        remaining: usize::from(self.header[1]),
                    };
                }
                ReadPhase::Addons { remaining: 0 } => {
                    self.response_deadline = None;
                    self.read_phase = ReadPhase::Header {
                        filled: 0,
                        first: true,
                    };
                }
                ReadPhase::Addons { remaining } => {
                    let read = ready!(poll_read_slice(
                        &mut self.inner,
                        cx,
                        &mut self.scratch[..remaining],
                    ))?;
                    self.read_phase = ReadPhase::Addons {
                        remaining: remaining - require_bytes(read)?,
                    };
                }
                ReadPhase::Header { filled, first } => {
                    let offset = if first { UUID_LEN } else { 0 };
                    let need = offset + FRAME_HEADER_LEN;
                    let read = ready!(poll_read_slice(
                        &mut self.inner,
                        cx,
                        &mut self.header[filled..need],
                    ))?;
                    if read == 0 && filled == 0 {
                        self.read_phase = ReadPhase::Closed;
                        return Poll::Ready(Ok(()));
                    }
                    let filled = filled + require_bytes(read)?;
                    if filled < need {
                        self.read_phase = ReadPhase::Header { filled, first };
                        continue;
                    }
                    if first && self.header[..UUID_LEN] != self.uuid {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected VLESS Vision response UUID [vless-vision-frame]",
                        )));
                    }
                    let command = Command::try_from(self.header[offset])?;
                    let content =
                        u16::from_be_bytes([self.header[offset + 1], self.header[offset + 2]]);
                    let padding =
                        u16::from_be_bytes([self.header[offset + 3], self.header[offset + 4]]);
                    self.read_phase = ReadPhase::Content {
                        remaining: usize::from(content),
                        padding: usize::from(padding),
                        command,
                    };
                }
                ReadPhase::Content {
                    remaining: 0,
                    padding,
                    command,
                } => {
                    self.read_phase = ReadPhase::Padding {
                        remaining: padding,
                        command,
                    };
                }
                ReadPhase::Content {
                    remaining,
                    padding,
                    command,
                } => {
                    let want = output.remaining().min(remaining);
                    let start = output.filled().len();
                    let slice = output.initialize_unfilled_to(want);
                    let read = ready!(poll_read_slice(&mut self.inner, cx, slice))?;
                    let read = require_bytes(read)?;
                    output.advance(read);
                    self.server_hello.observe(&output.filled()[start..]);
                    self.read_phase = ReadPhase::Content {
                        remaining: remaining - read,
                        padding,
                        command,
                    };
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::Padding {
                    remaining: 0,
                    command,
                } => {
                    self.read_phase = match command {
                        Command::Continue => ReadPhase::Header {
                            filled: 0,
                            first: false,
                        },
                        Command::End => ReadPhase::Through,
                        Command::Direct => {
                            self.inner.enable_raw_read()?;
                            ReadPhase::Through
                        }
                    };
                }
                ReadPhase::Padding { remaining, command } => {
                    let want = remaining.min(self.scratch.len());
                    let read = ready!(poll_read_slice(
                        &mut self.inner,
                        cx,
                        &mut self.scratch[..want],
                    ))?;
                    self.read_phase = ReadPhase::Padding {
                        remaining: remaining - require_bytes(read)?,
                        command,
                    };
                }
                ReadPhase::Through => {
                    let start = output.filled().len();
                    ready!(Pin::new(&mut self.inner).poll_read(cx, output))?;
                    self.server_hello.observe(&output.filled()[start..]);
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::Closed => return Poll::Ready(Ok(())),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_drain_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VLESS Vision writer is closed after a frame error",
            )));
        }
        if self.pending.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let result = self.poll_pending_frame(cx);
        self.write_failed = matches!(result, Poll::Ready(Err(_)));
        result
    }

    fn poll_pending_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        for _ in 0..IO_STEPS_PER_POLL {
            let rest = &self.pending[self.write_offset..];
            if rest.is_empty() {
                if self.pending_command == Command::Direct {
                    // The DIRECT frame itself goes through outer TLS.
                    ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                    self.inner.enable_raw_write()?;
                }
                self.write_through = self.pending_command != Command::Continue;
                self.pending.clear();
                self.write_offset = 0;
                return Poll::Ready(Ok(()));
            }
            let wrote = ready!(Pin::new(&mut self.inner).poll_write(cx, rest))?;
            if wrote == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_offset += wrote;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: RawSwitch> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let result = this.poll_padded_read(cx, output);
        if result.is_pending()
            && let Some(deadline) = &mut this.response_deadline
            && deadline.as_mut().poll(cx).is_ready()
        {
            this.read_phase = ReadPhase::Closed;
            this.response_deadline = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "VLESS response header timed out",
            )));
        }
        if matches!(result, Poll::Ready(Err(_))) {
            this.read_phase = ReadPhase::Closed;
            this.response_deadline = None;
        }
        result
    }
}

impl<S: RawSwitch> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain_frame(cx))?;
        if this.write_through {
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }

        let data = &data[..data.len().min(CONTENT_LIMIT)];
        let (take, command, long_padding) =
            this.client_tls.inspect(data, this.server_hello.result());
        append_frame(
            &mut this.pending,
            None,
            command,
            &data[..take],
            long_padding,
        );
        this.pending_command = command;

        // The caller's bytes have been accepted into the bounded buffer.
        // An unfinished frame belongs to the stream across canceled writes.
        if let Poll::Ready(Err(error)) = this.poll_drain_frame(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_frame(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_frame(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn poll_read_slice(
    stream: &mut (impl AsyncRead + Unpin),
    cx: &mut Context<'_>,
    output: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut output = ReadBuf::new(output);
    ready!(Pin::new(stream).poll_read(cx, &mut output))?;
    Poll::Ready(Ok(output.filled().len()))
}

fn require_bytes(size: usize) -> io::Result<usize> {
    if size == 0 {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated VLESS Vision response or padding frame [vless-vision-frame]",
        ))
    } else {
        Ok(size)
    }
}

#[cfg(test)]
mod tests;
