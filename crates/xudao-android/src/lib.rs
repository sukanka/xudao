//! Descriptor ownership and cancellable readiness for a `VpnService` packet consumer.

#![cfg(any(target_os = "android", target_os = "linux"))]
#![deny(unsafe_op_in_unsafe_fn)]

mod descriptor;
pub use descriptor::{DescriptorError, FdTun, Readiness, StopHandle};

#[cfg(any(test, all(target_os = "android", feature = "jni")))]
mod boundary;

#[cfg(all(target_os = "android", feature = "jni"))]
mod jni;

pub mod protect;
