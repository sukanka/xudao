//! TCP side of the Android packet pump. The pump owns the raw-IP descriptor
//! and multiplexes TCP packets with the UDP path.

use std::collections::HashMap;
use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::task::{Id, JoinError, JoinSet};
use xudao_netstack::{FlowId, NetStack, SmoltcpNetStack, TcpFlow, TcpStream};
use xudao_proxy::{
    ConnectionMeta, Dialer, InboundType, PeekableStream, Target, TargetHost, TrafficHandler,
};

use crate::{OwnerProtocol, OwnerUidResolver};

pub use xudao_netstack::{
    PacketDisposition as TcpPacketDisposition, TcpConfigError, TcpLimits, TcpStats,
};

/// Dispatches established flows to the ordinary proxy handler on the caller's
/// Tokio runtime. One caller owns the adapter and drives packet processing.
/// The pump must stop submitting packets before awaiting `stop`.
pub struct TcpAdapter {
    stack: SmoltcpNetStack,
    wake: Arc<Notify>,
    limits: TcpLimits,
    handler: Arc<dyn TrafficHandler>,
    owner_uid: Option<OwnerUidResolver>,
    inbound: Arc<str>,
    dns: Option<(SocketAddr, Dialer)>,
    tasks: JoinSet<bool>,
    flows: HashMap<Id, FlowId>,
}

impl TcpAdapter {
    pub fn new(
        mtu: usize,
        limits: TcpLimits,
        handler: Arc<dyn TrafficHandler>,
        owner_uid: Option<OwnerUidResolver>,
    ) -> Result<Self, TcpConfigError> {
        let stack = SmoltcpNetStack::new(mtu, limits, Instant::now())?;
        Ok(Self {
            wake: stack.wake_source(),
            stack,
            limits,
            handler,
            owner_uid,
            inbound: Arc::from("vpn"),
            dns: None,
            tasks: JoinSet::new(),
            flows: HashMap::with_capacity(limits.max_flows),
        })
    }

    pub(crate) fn capture_dns(&mut self, listener: SocketAddr, dialer: Dialer) {
        self.dns = Some((listener, dialer));
    }

    /// Hand a raw IP packet to the stack. A full reply queue leaves ingress
    /// untouched so the pump can retry the same bytes after draining egress.
    pub fn receive(&mut self, packet: &[u8]) -> TcpPacketDisposition {
        self.stack.receive(Instant::now(), packet)
    }

    /// Progress sockets and start newly established handlers. Call after each
    /// input packet, each wake from `ready`, and after draining egress.
    pub fn poll(&mut self) {
        while let Some(result) = self.tasks.try_join_next_with_id() {
            self.finished(result);
        }
        let Self {
            stack,
            tasks,
            flows,
            limits,
            handler,
            owner_uid,
            inbound,
            dns,
            ..
        } = self;
        stack.poll(Instant::now(), |flow| {
            // Cancelled tasks occupy their dispatch slots until joined.
            if tasks.len() == limits.max_flows {
                return false;
            }
            let id = flow.id;
            let dns = dns
                .as_ref()
                .filter(|_| flow.original_dst.port() == 53)
                .cloned();
            let task = tasks.spawn(dispatch(
                flow,
                Arc::clone(handler),
                owner_uid.clone(),
                Arc::clone(inbound),
                dns,
            ));
            flows.insert(task.id(), id);
            true
        });
    }

    /// Wait for stream I/O, a handler outcome, or a stack deadline. This is
    /// cancel-safe for use alongside packet readiness and a stop signal.
    pub async fn ready(&mut self) {
        let deadline = self.stack.next_poll(Instant::now());
        tokio::select! {
            _ = self.wake.notified() => {},
            _ = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => pending::<()>().await,
                }
            } => {},
            result = self.tasks.join_next_with_id(), if !self.tasks.is_empty() => {
                if let Some(result) = result {
                    self.finished(result);
                }
            }
        }
    }

    pub fn packet(&self) -> Option<&[u8]> {
        self.stack.packet()
    }

    pub fn consume_packet(&mut self) {
        self.stack.consume_packet();
    }

    pub fn stats(&self) -> TcpStats {
        self.stack.stats()
    }

    /// Cancel flow work, release all packet/socket state and join handlers.
    pub async fn stop(mut self) -> TcpStats {
        self.stack.shutdown();
        self.tasks.shutdown().await;
        self.stack.stats()
    }

    fn finished(&mut self, result: Result<(Id, bool), JoinError>) {
        let (task, success) = match result {
            Ok(result) => result,
            Err(error) => (error.id(), false),
        };
        if let Some(id) = self.flows.remove(&task) {
            self.stack.finish(id, success);
        }
    }
}

async fn dispatch(
    flow: TcpFlow,
    handler: Arc<dyn TrafficHandler>,
    owner_uid: Option<OwnerUidResolver>,
    inbound: Arc<str>,
    dns: Option<(SocketAddr, Dialer)>,
) -> bool {
    let TcpFlow {
        client,
        original_dst,
        mut stream,
        mut cancelled,
        ..
    } = flow;
    let service = async {
        if let Some((listener, dialer)) = dns {
            let mut upstream = dialer.connect_addr(listener).await?;
            tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            return Ok(());
        }
        let target = Target::new(TargetHost::Ip(original_dst.ip()), original_dst.port())?;
        let process = match owner_uid {
            Some(resolver) => {
                resolver
                    .resolve(OwnerProtocol::Tcp, client, original_dst)
                    .await
            }
            None => None,
        };
        let meta = ConnectionMeta {
            inbound,
            inbound_port: 0,
            source: client,
            client_remote: Some(original_dst),
            process,
        };
        handler
            .handle_tcp_with_inbound_type(
                target,
                Box::new(PeekableTcp(stream)),
                meta,
                InboundType::Tun,
            )
            .await
    };
    tokio::select! {
        biased;
        _ = &mut cancelled => false,
        result = service => result.is_ok(),
    }
}

struct PeekableTcp(TcpStream);

impl PeekableStream for PeekableTcp {
    fn poll_peek(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.poll_peek(cx, out)
    }
}

impl AsyncRead for PeekableTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, out)
    }
}

impl AsyncWrite for PeekableTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}
