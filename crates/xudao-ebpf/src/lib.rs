//! Shared eBPF ABI and TC classifier for xudao.
//!
//! The crate is host-buildable: non-BPF targets compile only the shared
//! [`abi`] module, while the classifier and the `aya-ebpf` dependency are
//! compiled only for `bpfel-unknown-none`.

#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]
#![cfg_attr(
    not(any(target_arch = "bpf", feature = "userspace")),
    forbid(unsafe_code)
)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod abi;

#[cfg(target_arch = "bpf")]
pub mod classifier;

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
