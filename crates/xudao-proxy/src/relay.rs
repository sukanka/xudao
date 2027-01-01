use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};

use crate::error::Result;

pub async fn relay<A, B>(mut client: A, mut remote: B) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    Ok(copy_bidirectional(&mut client, &mut remote).await?)
}

/// Defers the upstream write shutdown of one bounded HTTP forward request.
///
/// A bounded request stream reports end-of-file once its declared body has been
/// replayed. Propagating that as a write shutdown sends FIN while an
/// asynchronous origin may still be preparing its response, and some servers
/// treat it as a client abort. This wrapper flushes the pending request bytes
/// when the bounded request completed instead, so the origin can finish and
/// close the response; the socket is dropped when the relay ends. A genuine
/// client end-of-file, as reported for unbounded upgrades, chunked bodies or an
/// incomplete declared body, keeps the real shutdown. Reads, writes, flush,
/// counting and cancellation pass through unchanged.
pub struct DeferredShutdown<S> {
    inner: S,
    /// Set by the bounded request stream when its synthetic end was reached.
    completed: Arc<AtomicBool>,
}

impl<S> DeferredShutdown<S> {
    pub fn new(inner: S, completed: Arc<AtomicBool>) -> Self {
        Self { inner, completed }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DeferredShutdown<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DeferredShutdown<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    /// Flush after the synthetic end of a completed bounded request; a genuine
    /// client end-of-file still shuts the origin write side down.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.completed.load(Ordering::Relaxed) {
            return Pin::new(&mut this.inner).poll_flush(cx);
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Relay while accumulating byte counters for each direction.
///
/// `upload` counts bytes read from the client (client to remote) and
/// `download` counts bytes read from the remote (remote to client). Counters are
/// updated as data flows, so callers can observe live totals.
pub async fn relay_counted<A, B>(
    client: A,
    remote: B,
    upload: &AtomicU64,
    download: &AtomicU64,
) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut client = ReadCounter {
        inner: client,
        counter: upload,
    };
    let mut remote = ReadCounter {
        inner: remote,
        counter: download,
    };
    Ok(copy_bidirectional(&mut client, &mut remote).await?)
}

struct ReadCounter<'a, S> {
    inner: S,
    counter: &'a AtomicU64,
}

impl<S> AsyncRead for ReadCounter<'_, S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len().saturating_sub(before);
            this.counter.fetch_add(read as u64, Ordering::Relaxed);
        }
        result
    }
}

impl<S> AsyncWrite for ReadCounter<'_, S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counts_bytes_in_both_directions() {
        let (mut client, mut client_peer) = tokio::io::duplex(1024);
        let (mut remote, mut remote_peer) = tokio::io::duplex(1024);
        let upload = AtomicU64::new(0);
        let download = AtomicU64::new(0);

        let client_task = tokio::spawn(async move {
            client_peer.write_all(b"ping").await.expect("client write");
            let mut response = [0u8; 4];
            client_peer
                .read_exact(&mut response)
                .await
                .expect("client read");
            response
        });
        let remote_task = tokio::spawn(async move {
            let mut request = [0u8; 4];
            remote_peer
                .read_exact(&mut request)
                .await
                .expect("remote read");
            remote_peer.write_all(b"pong").await.expect("remote write");
            request
        });

        let (relay, client_response, remote_request) = tokio::join!(
            relay_counted(&mut client, &mut remote, &upload, &download),
            client_task,
            remote_task
        );
        assert_eq!(relay.expect("relay"), (4, 4));
        assert_eq!(&client_response.expect("client task"), b"pong");
        assert_eq!(&remote_request.expect("remote task"), b"ping");
        assert_eq!(upload.load(Ordering::Relaxed), 4);
        assert_eq!(download.load(Ordering::Relaxed), 4);
    }
}
