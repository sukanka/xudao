//! Raw-IP TCP termination for a packet pump. The caller owns the packet I/O
//! and drives the stack on one thread or task.

#![forbid(unsafe_code)]

mod device;
mod stream;

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::{Duration as StackDuration, Instant as StackInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr,
    TcpControl, TcpPacket, TcpRepr,
};
use thiserror::Error;
use tokio::sync::{Notify, oneshot};

use device::{PacketDevice, PacketQueue};
pub use stream::TcpStream;
use stream::{BUFFER_BYTES, Bridge};

const MIN_MTU: usize = 1280;
const MAX_MTU: usize = u16::MAX as usize;
pub const MAX_TCP_FLOWS: usize = 1024;
pub const MAX_TCP_NEW_FLOWS_PER_SECOND: usize = 1024;
const ADMISSION_WINDOW: Duration = Duration::from_secs(1);
const MAX_TIMEOUT: Duration = Duration::from_secs(86_400);

/// TCP limits shared by the packet stack and its dispatcher.
#[derive(Clone, Copy, Debug)]
pub struct TcpLimits {
    pub max_flows: usize,
    pub new_flows_per_second: usize,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
}

impl Default for TcpLimits {
    fn default() -> Self {
        Self {
            max_flows: 256,
            new_flows_per_second: 128,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Error)]
pub enum TcpConfigError {
    #[error("TCP packet MTU {0} is outside 1280..=65535")]
    Mtu(usize),
    #[error("TCP caps must be 1..=1024 and timeouts 1 ms..=24 h")]
    Limits,
    #[error("could not configure the TCP packet interface")]
    Interface,
}

impl TcpConfigError {
    /// Stable code from ADR 0011, section 4.3.
    pub const fn code(&self) -> i32 {
        match self {
            Self::Mtu(_) | Self::Limits => 1,
            Self::Interface => 11,
        }
    }
}

impl TcpLimits {
    /// Validate limits against the bounded smoltcp adapter contract.
    pub fn validate(&self) -> Result<(), TcpConfigError> {
        let timeouts = Duration::from_millis(1)..=MAX_TIMEOUT;
        if !(1..=MAX_TCP_FLOWS).contains(&self.max_flows)
            || !(1..=MAX_TCP_NEW_FLOWS_PER_SECOND).contains(&self.new_flows_per_second)
            || !timeouts.contains(&self.handshake_timeout)
            || !timeouts.contains(&self.idle_timeout)
        {
            return Err(TcpConfigError::Limits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketDisposition {
    Processed,
    Unsupported,
    Malformed,
    Oversized,
    /// The pump can retain the input and retry after consuming egress.
    Backpressured,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpStats {
    pub malformed: u64,
    pub unsupported: u64,
    pub oversized: u64,
    pub flow_limit: u64,
    pub admission_limit: u64,
    pub unknown_tuple: u64,
    pub established: u64,
    pub dispatch_limit: u64,
    pub handshake_expired: u64,
    pub live_flows: usize,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Tuple {
    client: SocketAddr,
    original_dst: SocketAddr,
}

/// Identifies one incarnation of a client/original-destination tuple.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowId {
    tuple: Tuple,
    generation: u64,
    dscp: u8,
}

/// A flow is handed to the dispatcher after the final handshake ACK.
/// Cancellation resolves on reset, expiry or stack shutdown.
pub struct TcpFlow {
    pub id: FlowId,
    pub client: SocketAddr,
    pub original_dst: SocketAddr,
    pub stream: TcpStream,
    pub cancelled: oneshot::Receiver<()>,
}

impl TcpFlow {
    /// DSCP from the first validated SYN of this flow incarnation, excluding ECN.
    pub fn dscp(&self) -> u8 {
        self.id.dscp
    }
}

/// Packet pump interface. Drive with a monotonic clock, and call `poll` after
/// ingress or a wake and after freeing egress space. Keep the egress head until
/// it has been accepted by the packet writer.
pub trait NetStack {
    fn receive(&mut self, now: Instant, packet: &[u8]) -> PacketDisposition;
    /// Return `false` from `accept` to reset an established flow when its
    /// dispatcher has no slot.
    fn poll(&mut self, now: Instant, accept: impl FnMut(TcpFlow) -> bool);
    fn next_poll(&mut self, now: Instant) -> Option<Instant>;
    fn packet(&self) -> Option<&[u8]>;
    fn consume_packet(&mut self);
    fn finish(&mut self, flow: FlowId, success: bool);
}

struct Row {
    socket: SocketHandle,
    id: FlowId,
    handshake_deadline: Instant,
    // LAST-ACK acknowledgement or TIME-WAIT completion can close the wire
    // while the handler still has buffered client bytes to read.
    clean_deadline: Option<Instant>,
    active: Option<Active>,
}

struct Active {
    bridge: Arc<Bridge>,
    // Dropping this sender also wakes the dispatcher's cancellation wait.
    _cancel: oneshot::Sender<()>,
    done: bool,
}

/// IPv4/IPv6 TCP termination using smoltcp with a bounded raw-IP device.
pub struct SmoltcpNetStack {
    base: Instant,
    mtu: usize,
    limits: TcpLimits,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<Tuple, Row>,
    admissions: VecDeque<Instant>,
    packets: PacketQueue,
    wake: Arc<Notify>,
    generation: u64,
    stats: TcpStats,
}

impl SmoltcpNetStack {
    pub fn new(mtu: usize, limits: TcpLimits, now: Instant) -> Result<Self, TcpConfigError> {
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(TcpConfigError::Mtu(mtu));
        }
        limits.validate()?;
        let mut packets = PacketQueue::new(mtu);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(
            config,
            &mut PacketDevice {
                input: None,
                output: &mut packets,
            },
            StackInstant::ZERO,
        );
        // AnyIP accepts unicast destinations routed through a local address.
        // Socket endpoints always use the intercepted destination instead.
        let ipv4 = Ipv4Addr::new(192, 0, 2, 254);
        let ipv6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0xffff);
        let mut addresses_added = false;
        iface.update_ip_addrs(|addresses| {
            addresses_added = addresses.push(IpCidr::new(ipv4.into(), 32)).is_ok()
                && addresses.push(IpCidr::new(ipv6.into(), 128)).is_ok();
        });
        if !addresses_added {
            return Err(TcpConfigError::Interface);
        }
        iface
            .routes_mut()
            .add_default_ipv4_route(ipv4)
            .map_err(|_| TcpConfigError::Interface)?;
        iface
            .routes_mut()
            .add_default_ipv6_route(ipv6)
            .map_err(|_| TcpConfigError::Interface)?;
        iface.set_any_ip(true);
        Ok(Self {
            base: now,
            mtu,
            limits,
            iface,
            sockets: SocketSet::new(Vec::with_capacity(limits.max_flows)),
            flows: HashMap::with_capacity(limits.max_flows),
            admissions: VecDeque::with_capacity(limits.new_flows_per_second),
            packets,
            wake: Arc::new(Notify::new()),
            generation: 0,
            stats: TcpStats::default(),
        })
    }

    /// A shared wake source for consumed client bytes, new writes and local FIN.
    pub fn wake_source(&self) -> Arc<Notify> {
        Arc::clone(&self.wake)
    }

    pub fn stats(&self) -> TcpStats {
        TcpStats {
            live_flows: self.flows.len(),
            ..self.stats
        }
    }

    pub fn shutdown(&mut self) {
        for (_, row) in self.flows.drain() {
            if let Some(active) = row.active {
                active.bridge.reset();
            }
            self.sockets.remove(row.socket);
        }
        while self.packets.front().is_some() {
            self.packets.pop();
        }
    }

    fn time(&self, now: Instant) -> StackInstant {
        let elapsed = now.saturating_duration_since(self.base).as_millis();
        StackInstant::from_millis(elapsed.min(i64::MAX as u128 / 1000) as i64)
    }

    fn admit(&mut self, tuple: Tuple, now: Instant, dscp: u8) {
        if self.flows.len() == self.limits.max_flows {
            self.stats.flow_limit += 1;
            return;
        }
        while self
            .admissions
            .front()
            .is_some_and(|start| now.saturating_duration_since(*start) >= ADMISSION_WINDOW)
        {
            self.admissions.pop_front();
        }
        if self.admissions.len() == self.limits.new_flows_per_second {
            self.stats.admission_limit += 1;
            return;
        }
        let rx = tcp::SocketBuffer::new(vec![0; BUFFER_BYTES]);
        let tx = tcp::SocketBuffer::new(vec![0; BUFFER_BYTES]);
        let mut socket = tcp::Socket::new(rx, tx);
        if socket.listen(tuple.original_dst).is_err() {
            return;
        }
        self.admissions.push_back(now);
        self.generation = self.generation.wrapping_add(1);
        self.flows.insert(
            tuple,
            Row {
                socket: self.sockets.add(socket),
                id: FlowId {
                    tuple,
                    generation: self.generation,
                    dscp,
                },
                handshake_deadline: now + self.limits.handshake_timeout,
                clean_deadline: None,
                active: None,
            },
        );
    }
}

impl Drop for SmoltcpNetStack {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl NetStack for SmoltcpNetStack {
    fn receive(&mut self, now: Instant, packet: &[u8]) -> PacketDisposition {
        use PacketDisposition::{Backpressured, Malformed, Oversized, Processed, Unsupported};

        if packet.len() > self.mtu {
            self.stats.oversized += 1;
            return Oversized;
        }
        if self.packets.is_full() {
            return Backpressured;
        }
        let (tuple, tcp) = match parse(packet) {
            Ok(parsed) => parsed,
            Err(Unsupported) => {
                self.stats.unsupported += 1;
                return Unsupported;
            }
            Err(_) => {
                self.stats.malformed += 1;
                return Malformed;
            }
        };
        let time = self.time(now);
        if !self.flows.contains_key(&tuple) {
            if tcp.control == TcpControl::Syn && tcp.ack_number.is_none() {
                // parse() validated the IP and TCP headers before admission.
                let dscp = if tuple.client.is_ipv4() {
                    packet[1] >> 2
                } else {
                    ((packet[0] & 0x0f) << 2) | (packet[1] >> 6)
                };
                self.admit(tuple, now, dscp);
            } else {
                self.stats.unknown_tuple += 1;
            }
        }
        let row = self.flows.get_mut(&tuple);
        let prior = row
            .as_ref()
            .map(|row| self.sockets.get::<tcp::Socket>(row.socket).state());
        // A packet arriving on or after the handshake deadline cannot admit a
        // handler, even if the pump had been waiting on its packet writer.
        if let Some(row) = &row
            && row.active.is_none()
            && now >= row.handshake_deadline
            && prior == Some(State::SynReceived)
        {
            self.sockets.get_mut::<tcp::Socket>(row.socket).abort();
            self.stats.handshake_expired += 1;
            return Processed;
        }
        self.iface.poll_ingress_single(
            time,
            &mut PacketDevice {
                input: Some(packet),
                output: &mut self.packets,
            },
            &mut self.sockets,
        );
        if let Some(row) = row {
            let socket = self.sockets.get_mut::<tcp::Socket>(row.socket);
            match socket.state() {
                // A SYN-RECEIVED socket can revert to Listen on RST. Do not let
                // it claim a future SYN with the same destination and a new client.
                State::Listen => socket.abort(),
                State::Closed if tcp.control == TcpControl::Rst && prior != Some(State::Closed) => {
                    row.clean_deadline = None;
                }
                State::Closed if prior == Some(State::LastAck) => {
                    row.clean_deadline = Some(now + self.limits.idle_timeout);
                }
                _ => {}
            }
        }
        Processed
    }

    fn poll(&mut self, now: Instant, mut accept: impl FnMut(TcpFlow) -> bool) {
        let time = self.time(now);
        for row in self.flows.values_mut() {
            let socket = self.sockets.get_mut::<tcp::Socket>(row.socket);
            if row.active.is_none() {
                if socket.state() == State::SynReceived && now >= row.handshake_deadline {
                    socket.abort();
                    self.stats.handshake_expired += 1;
                }
                if matches!(socket.state(), State::Established | State::CloseWait) {
                    socket.set_timeout(Some(StackDuration::from_millis(
                        self.limits.idle_timeout.as_millis() as u64,
                    )));
                    let bridge = Arc::new(Bridge::new());
                    let (cancel, cancelled) = oneshot::channel();
                    let stream = TcpStream::new(Arc::clone(&bridge), Arc::clone(&self.wake));
                    self.stats.established += 1;
                    if accept(TcpFlow {
                        id: row.id,
                        client: row.id.tuple.client,
                        original_dst: row.id.tuple.original_dst,
                        stream,
                        cancelled,
                    }) {
                        row.active = Some(Active {
                            bridge,
                            _cancel: cancel,
                            done: false,
                        });
                    } else {
                        self.stats.dispatch_limit += 1;
                        bridge.reset();
                        socket.abort();
                    }
                }
            }
            if let Some(active) = &row.active {
                if socket.state() == State::TimeWait && row.clean_deadline.is_none() {
                    row.clean_deadline = Some(now + self.limits.idle_timeout);
                    // TIME-WAIT uses its own timer. An idle timeout there would
                    // abort a connection which has already exchanged both FINs.
                    socket.set_timeout(None);
                }
                if socket.state() != State::Closed || row.clean_deadline.is_some() {
                    pump(socket, active);
                }
            }
        }
        self.iface.poll_egress(
            time,
            &mut PacketDevice {
                input: None,
                output: &mut self.packets,
            },
            &mut self.sockets,
        );
        self.flows.retain(|_, row| {
            let socket = self.sockets.get::<tcp::Socket>(row.socket);
            if socket.state() != State::Closed || socket.remote_endpoint().is_some() {
                return true;
            }
            if let Some(active) = &row.active {
                if row.clean_deadline.is_some_and(|deadline| now < deadline) && !active.done {
                    return true;
                }
                if row.clean_deadline.is_none() || !active.done {
                    active.bridge.reset();
                }
            }
            self.sockets.remove(row.socket);
            false
        });
    }

    fn next_poll(&mut self, now: Instant) -> Option<Instant> {
        if self.packets.is_full() {
            return None;
        }
        let time = self.time(now);
        let socket_poll = self.iface.poll_at(time, &self.sockets).map(|deadline| {
            let millis = deadline.total_millis().saturating_sub(time.total_millis());
            now + Duration::from_millis(millis.max(0) as u64)
        });
        self.flows
            .values()
            .filter_map(|row| {
                let socket = self.sockets.get::<tcp::Socket>(row.socket);
                match socket.state() {
                    State::SynReceived => Some(row.handshake_deadline),
                    State::Closed => row.clean_deadline,
                    _ => None,
                }
            })
            .chain(socket_poll)
            .min()
    }

    fn packet(&self) -> Option<&[u8]> {
        self.packets.front()
    }

    fn consume_packet(&mut self) {
        self.packets.pop();
    }

    fn finish(&mut self, flow: FlowId, success: bool) {
        let Some(row) = self.flows.get_mut(&flow.tuple).filter(|row| row.id == flow) else {
            return;
        };
        if let Some(active) = &mut row.active {
            active.done = true;
            active.bridge.finish_writing();
            if !success {
                active.bridge.reset();
                row.clean_deadline = None;
                self.sockets.get_mut::<tcp::Socket>(row.socket).abort();
            }
        }
    }
}

fn pump(socket: &mut tcp::Socket<'_>, active: &Active) {
    let closing = matches!(socket.state(), State::TimeWait | State::Closed);
    while socket.can_recv() {
        let count = socket.recv(|bytes| {
            let count = if active.done {
                bytes.len()
            } else {
                active.bridge.receive(bytes, closing)
            };
            (count, count)
        });
        if !matches!(count, Ok(n) if n != 0) {
            break;
        }
    }
    if !socket.may_recv() && socket.recv_queue() == 0 {
        active.bridge.peer_finished();
    }
    while socket.can_send() && active.bridge.has_tx() {
        let count = socket.send(|out| {
            let count = active.bridge.transmit(out);
            (count, count)
        });
        if !matches!(count, Ok(n) if n != 0) {
            break;
        }
    }
    if socket.may_send() && active.bridge.ready_to_close() {
        socket.close();
    }
}

fn parse(packet: &[u8]) -> Result<(Tuple, TcpRepr<'_>), PacketDisposition> {
    use PacketDisposition::{Malformed, Unsupported};

    let checksum = ChecksumCapabilities::default();
    let (src, dst, protocol, payload) = match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            let ip = Ipv4Packet::new_checked(packet).map_err(|_| Malformed)?;
            if ip.header_len() < 20 || packet.len() != usize::from(ip.total_len()) {
                return Err(Malformed);
            }
            if ip.more_frags() || ip.frag_offset() != 0 {
                return Err(Unsupported);
            }
            let repr = Ipv4Repr::parse(&ip, &checksum).map_err(|_| Malformed)?;
            (
                IpAddress::Ipv4(repr.src_addr),
                IpAddress::Ipv4(repr.dst_addr),
                repr.next_header,
                ip.payload(),
            )
        }
        Some(6) => {
            let ip = Ipv6Packet::new_checked(packet).map_err(|_| Malformed)?;
            if packet.len() != 40 + usize::from(ip.payload_len()) {
                return Err(Malformed);
            }
            let repr = Ipv6Repr::parse(&ip).map_err(|_| Malformed)?;
            (
                IpAddress::Ipv6(repr.src_addr),
                IpAddress::Ipv6(repr.dst_addr),
                repr.next_header,
                ip.payload(),
            )
        }
        Some(_) => return Err(Unsupported),
        None => return Err(Malformed),
    };
    if protocol != IpProtocol::Tcp || !src.is_unicast() || !dst.is_unicast() {
        return Err(Unsupported);
    }
    let segment = TcpPacket::new_checked(payload).map_err(|_| Malformed)?;
    let repr = TcpRepr::parse(&segment, &src, &dst, &checksum).map_err(|_| Malformed)?;
    if repr.max_seg_size == Some(0) {
        return Err(Malformed);
    }
    let tuple = Tuple {
        client: SocketAddr::new(src.into(), repr.src_port),
        original_dst: SocketAddr::new(dst.into(), repr.dst_port),
    };
    Ok((tuple, repr))
}

#[cfg(test)]
mod tests;
