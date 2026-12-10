use std::future::Future;
use std::io;
use std::pin::Pin;

use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at, timeout};

use super::{Flow, HEARTBEAT_INTERVAL};

const CLOSE_GRACE: Duration = Duration::from_millis(250);

pub(super) struct EndpointOwner {
    admitted: Option<AdmittedEndpoint>,
    runtime: Handle,
    heartbeat: Option<JoinHandle<()>>,
    grace: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

struct AdmittedEndpoint {
    endpoint: Endpoint,
    _permit: OwnedSemaphorePermit,
}

impl EndpointOwner {
    pub(super) fn new(endpoint: Endpoint, permit: OwnedSemaphorePermit) -> Self {
        Self {
            admitted: Some(AdmittedEndpoint {
                endpoint,
                _permit: permit,
            }),
            runtime: Handle::current(),
            heartbeat: None,
            grace: None,
        }
    }

    pub(super) fn on_close(&mut self, grace: impl Future<Output = ()> + Send + 'static) {
        self.grace = Some(Box::pin(grace));
    }

    pub(super) fn start_heartbeat(&mut self, connection: &Connection) {
        if connection.max_datagram_size().is_some() {
            self.heartbeat = Some(self.runtime.spawn(heartbeat(connection.clone())));
        }
    }
}

impl Drop for EndpointOwner {
    fn drop(&mut self) {
        if let Some(heartbeat) = self.heartbeat.take() {
            heartbeat.abort();
        }
        let Some(admitted) = self.admitted.take() else {
            return;
        };
        let grace = self.grace.take();
        if grace.is_none() {
            admitted.endpoint.close(0u32.into(), b"");
        }
        self.runtime.spawn(async move {
            if let Some(grace) = grace {
                let _ = timeout(CLOSE_GRACE, grace).await;
                admitted.endpoint.close(0u32.into(), b"");
            }
            admitted.endpoint.wait_idle().await;
            drop(admitted);
        });
    }
}

async fn heartbeat(connection: Connection) {
    let mut ticks = interval_at(Instant::now() + HEARTBEAT_INTERVAL, HEARTBEAT_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = connection.closed() => return,
            _ = ticks.tick() => {
                // Waiting avoids evicting application datagrams from Quinn's send buffer.
                let frame = Bytes::from_static(&[0x05, 0x04]);
                if connection.send_datagram_wait(frame).await.is_err() {
                    return;
                }
            }
        }
    }
}

pub(super) async fn dissociate(connection: Connection) {
    let [hi, lo] = super::wire::ASSOCIATION_ID.to_be_bytes();
    if let Ok(mut stream) = connection.open_uni().await
        && stream.write_all(&[0x05, 0x03, hi, lo]).await.is_ok()
        && stream.finish().is_ok()
    {
        let _ = stream.stopped().await;
    }
}

pub(super) struct TcpStream {
    send: SendStream,
    recv: RecvStream,
    flow: Flow,
    write_finished: bool,
}

impl TcpStream {
    pub(super) fn new(send: SendStream, recv: RecvStream, flow: Flow) -> Self {
        Self {
            send,
            recv,
            flow,
            write_finished: false,
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_finished {
            return Poll::Ready(Ok(()));
        }
        let result = AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx);
        self.write_finished = matches!(result, Poll::Ready(Ok(())));
        result
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if !self.write_finished {
            let _ = self.send.finish();
        }
        let delivered = self.send.stopped();
        self.flow.endpoint.on_close(async move {
            let _ = delivered.await;
        });
    }
}
