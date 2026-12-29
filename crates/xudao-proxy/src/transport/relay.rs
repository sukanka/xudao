//! Ownership of a duplex TCP codec and its background task.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::ProxyTransport;
use crate::Result;

pub(crate) const DUPLEX_BUFFER: usize = 64 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(crate) struct Lifetime(Option<CancellationToken>);

impl Lifetime {
    pub(crate) async fn downlink(self, read: impl Future<Output = Result<()>>) -> Result<()> {
        let Some(closed) = self.0 else {
            return read.await;
        };
        tokio::select! {
            biased;
            _ = closed.cancelled() => Ok(()),
            // A concurrent full drop can also wake a pending write to the
            // duplex reader with BrokenPipe. Do not lose the queued upload.
            result = read => if closed.is_cancelled() { Ok(()) } else { result },
        }
    }
}

pub(crate) enum Owner {
    Pool,
    Stream,
    #[cfg(target_os = "linux")]
    Isolated,
}

pub(crate) fn spawn<F: Future<Output = ()> + Send + 'static>(
    owner: Owner,
    run: impl FnOnce(DuplexStream, Lifetime) -> F,
) -> ProxyTransport {
    let (client, codec) = tokio::io::duplex(DUPLEX_BUFFER);
    if matches!(owner, Owner::Pool) {
        // The pool aborts and joins its physical relay before releasing the slot.
        return ProxyTransport {
            io: Box::new(client),
            relay: Some(tokio::spawn(run(codec, Lifetime::default()))),
        };
    }

    let closed = CancellationToken::new();
    let guard = closed.clone().drop_guard();
    let relay = run(codec, Lifetime(Some(closed.clone())));
    tokio::spawn(async move {
        tokio::pin!(relay);
        tokio::select! {
            biased;
            _ = closed.cancelled() => {
                #[cfg(target_os = "linux")]
                if matches!(owner, Owner::Isolated) {
                    return;
                }
                // Duplex shutdown only closes the local buffer. Stop the downlink
                // and let the uplink finish queued bytes and its protocol FIN.
                let _ = tokio::time::timeout(DRAIN_TIMEOUT, relay).await;
            }
            () = &mut relay => {}
        }
    });
    ProxyTransport {
        io: Box::new(Stream {
            _guard: guard,
            client,
        }),
        relay: None,
    }
}

struct Stream {
    // Signal full drop before closing the duplex reader. A write half-close
    // leaves this guard alive so that the peer can still send its response.
    _guard: DropGuard,
    client: DuplexStream,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn full_drop_bounds_a_stalled_upload() {
        let (held, mut released) = tokio::sync::oneshot::channel::<()>();
        let stream = spawn(Owner::Stream, |_, _| async move {
            let _held = held;
            std::future::pending::<()>().await;
        });
        tokio::time::sleep(DRAIN_TIMEOUT * 2).await;
        assert_eq!(
            released.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );
        drop(stream);
        tokio::time::timeout(DRAIN_TIMEOUT * 2, released)
            .await
            .expect("relay must release its resources")
            .expect_err("sender should be dropped");
    }
}
