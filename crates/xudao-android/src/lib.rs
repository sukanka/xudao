//! Descriptor ownership and cancellable packet I/O for a `VpnService` consumer.

#![cfg(any(target_os = "android", target_os = "linux"))]
#![deny(unsafe_op_in_unsafe_fn)]

mod descriptor;
pub use descriptor::{DescriptorError, FdTun, Readiness, StopHandle};

mod packet;
pub use packet::{
    MAX_PACKET_MTU, PacketError, PacketRead, PacketReader, PacketWrite, PacketWriter,
};

#[cfg(any(test, all(target_os = "android", feature = "jni")))]
mod boundary;

#[cfg(all(target_os = "android", feature = "jni"))]
mod jni;
