//! Descriptor ownership, cancellable packet I/O, and bounded TCP/UDP dispatch
//! for a `VpnService` consumer.

#![cfg(any(target_os = "android", target_os = "linux"))]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod config;

mod forwarder;
pub use forwarder::{
    AndroidForwarder, ForwarderError, ForwarderOptions, ForwarderReport, ForwarderStats,
};
mod pump;

mod descriptor;
pub use descriptor::{DescriptorError, FdTun, Readiness, StopHandle};

mod ip;
pub use ip::{
    DropClass, MAX_UDP_PAYLOAD, MalformedPacket, UdpDatagram, UdpPacketError, UnsupportedPacket,
    build_udp_packet, parse_udp,
};

mod owner_uid;
pub use owner_uid::{OwnerProtocol, OwnerUidRegistry, OwnerUidResolver};

mod packet;
pub use packet::{
    MAX_PACKET_MTU, PacketError, PacketRead, PacketReader, PacketWrite, PacketWriter,
};

mod tcp;
pub use tcp::{TcpAdapter, TcpConfigError, TcpLimits, TcpPacketDisposition, TcpStats};

mod udp;
pub use udp::{
    DEFAULT_FLOW_QUEUE, DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_FLOWS, DEFAULT_NEW_FLOWS_PER_SECOND,
    DEFAULT_REPLY_QUEUE, DEFAULT_WRITE_QUEUE, DnsForwarding, DnsSocketFactory, FailureObserver,
    FlowFailure, TerminalReason, UdpEngineError, UdpEngineOptions, UdpEngineReport, UdpLimits,
    UdpPacketEngine, UdpStats, UdpStatsSnapshot,
};

#[cfg(any(test, feature = "jni"))]
mod boundary;

#[cfg(feature = "jni")]
mod control;
#[cfg(feature = "jni")]
mod import;
#[cfg(feature = "jni")]
mod jni;
#[cfg(feature = "jni")]
mod management;

pub mod protect;
