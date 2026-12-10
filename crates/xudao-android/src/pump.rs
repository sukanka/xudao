use std::io;
use std::os::fd::OwnedFd;
use std::sync::mpsc::SyncSender;

use rustix::io::{read, retry_on_intr, write};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::forwarder::{ForwarderError, ForwarderReport, ForwarderStats};
use crate::udp::UdpDispatch;
use crate::{FdTun, TcpAdapter, TcpPacketDisposition, TerminalReason, UdpEngineOptions};

pub(crate) type StatsRequest = SyncSender<ForwarderStats>;

/// Sole owner of the raw-IP fd. Only this pump reads ingress or writes egress.
pub(crate) struct PacketPump {
    packet: AsyncFd<OwnedFd>,
    stop: AsyncFd<OwnedFd>,
    tcp: TcpAdapter,
    udp: UdpDispatch,
    supervisor: JoinHandle<()>,
    mtu: usize,
}

impl PacketPump {
    pub(crate) fn new(
        tun: FdTun,
        tcp: TcpAdapter,
        options: UdpEngineOptions,
    ) -> Result<Self, ForwarderError> {
        let mtu = options.mtu;
        let (packet, stop) = tun.into_parts();
        // SAFETY: each registration owns its nonblocking descriptor until deregistration.
        let packet = unsafe { AsyncFd::register(packet) }.map_err(|_| ForwarderError::Tun)?;
        // SAFETY: the nonblocking pipe read end has the same exclusive ownership.
        let stop = unsafe { AsyncFd::register_with_interest(stop, Interest::READABLE) }
            .map_err(|_| ForwarderError::Io)?;
        let (udp, supervisor) =
            UdpDispatch::start(options).map_err(|error| ForwarderError::from_code(error.code()))?;
        Ok(Self {
            packet,
            stop,
            tcp,
            udp,
            supervisor,
            mtu,
        })
    }

    pub(crate) async fn run(
        self,
        stats_requests: mpsc::Receiver<StatsRequest>,
        server_lost: oneshot::Receiver<()>,
    ) -> Result<ForwarderReport, ForwarderError> {
        let Self {
            packet,
            stop,
            mut tcp,
            mut udp,
            mut supervisor,
            mtu,
        } = self;
        let mut stats = ForwarderStats::default();
        let mut supervisor_joined = false;
        let terminal = tokio::select! {
            biased;
            ready = stop.readable() => Ok(match ready {
                Ok(_) => TerminalReason::Stopped,
                Err(_) => TerminalReason::DeviceFault,
            }),
            _ = server_lost => Err(ForwarderError::Internal),
            _ = &mut supervisor => {
                supervisor_joined = true;
                Err(ForwarderError::Internal)
            },
            reason = forward(&packet, mtu, &mut tcp, &mut udp, &mut stats, stats_requests) => Ok(reason),
        };
        drop(packet);
        drop(stop);
        udp.stop(terminal.unwrap_or(TerminalReason::DeviceFault));
        stats.tcp = tcp.stop().await;
        if !supervisor_joined {
            supervisor.await.map_err(|_| ForwarderError::Internal)?;
        }
        stats.udp = udp.stats();
        Ok(ForwarderReport {
            terminal: terminal?,
            stats,
        })
    }
}

async fn forward(
    fd: &AsyncFd<OwnedFd>,
    mtu: usize,
    tcp: &mut TcpAdapter,
    udp: &mut UdpDispatch,
    stats: &mut ForwarderStats,
    mut requests: mpsc::Receiver<StatsRequest>,
) -> TerminalReason {
    let mut ingress = vec![0; mtu + 1];
    let mut held_tcp = 0;
    let mut udp_packet = Vec::with_capacity(mtu);
    let mut prefer_udp = false;
    loop {
        // Give the enclosing stop select a turn even with continuous immediately-ready I/O.
        tokio::task::consume_budget().await;
        let has_tcp = tcp.packet().is_some();
        let has_udp = !udp_packet.is_empty();
        let write_udp = has_udp && (prefer_udp || !has_tcp);
        tokio::select! {
            read = fd.async_io(Interest::READABLE, |fd| {
                retry_on_intr(|| read(fd, &mut ingress[..])).map_err(io::Error::from)
            }), if held_tcp == 0 => {
                let n = match read {
                    Err(_) => return TerminalReason::DeviceFault,
                    Ok(0) => return TerminalReason::EndOfStream,
                    Ok(n) if n > mtu => {
                        stats.oversized_reads += 1;
                        continue;
                    }
                    Ok(n) => n,
                };
                let packet = &ingress[..n];
                let protocol = match packet[0] >> 4 {
                    4 => packet.get(9),
                    6 => packet.get(6),
                    _ => None,
                };
                match protocol {
                    Some(6) => {
                        stats.tcp_ingress += 1;
                        if tcp.receive(packet) == TcpPacketDisposition::Backpressured {
                            held_tcp = n;
                        }
                        tcp.poll();
                    }
                    Some(17) => udp.receive(packet),
                    _ => stats.unhandled_packets += 1,
                }
            }
            ready = fd.writable(), if has_tcp || has_udp => {
                let Ok(mut ready) = ready else { return TerminalReason::DeviceFault };
                let bytes = if write_udp {
                    udp_packet.as_slice()
                } else {
                    let Some(bytes) = tcp.packet() else { return TerminalReason::DeviceFault };
                    bytes
                };
                let write = ready.try_io(|fd| {
                    retry_on_intr(|| write(fd.get_ref(), bytes)).map_err(io::Error::from)
                });
                match write {
                    Err(_) => continue, // stale readiness, re-arm the writer
                    Ok(Ok(n)) if n == bytes.len() => {}
                    _ => return TerminalReason::DeviceFault,
                }
                prefer_udp = !write_udp;
                if write_udp {
                    udp.written();
                    udp_packet.clear();
                } else {
                    stats.tcp_egress += 1;
                    tcp.consume_packet();
                    // Retry before poll can refill the slot we just released.
                    if held_tcp != 0
                        && tcp.receive(&ingress[..held_tcp]) != TcpPacketDisposition::Backpressured
                    {
                        held_tcp = 0;
                    }
                    tcp.poll();
                }
            }
            _ = tcp.ready() => tcp.poll(),
            received = udp.next_reply(&mut udp_packet), if !has_udp => {
                if !received {
                    return TerminalReason::DeviceFault;
                }
            }
            request = requests.recv() => {
                let Some(reply) = request else { return TerminalReason::Stopped };
                stats.tcp = tcp.stats();
                stats.udp = udp.stats();
                let _ = reply.try_send(*stats);
            }
        }
    }
}
