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

#[cfg(all(target_arch = "bpf", feature = "gki", feature = "udp-socket-object"))]
compile_error!("the GKI and UDP socket objects must be built separately");

#[cfg(all(target_arch = "bpf", not(feature = "udp-socket-object")))]
pub mod classifier;

#[cfg(any(
    test,
    all(
        target_arch = "bpf",
        not(any(feature = "gki", feature = "udp-socket-object"))
    )
))]
pub mod local_tcp;
#[cfg(any(test, all(target_arch = "bpf", feature = "udp-socket-object")))]
mod udp_socket;

// Aya creates every map in an ELF at load time. Keep the UDP ELF opaque to
// the classifier loader and aligned for zero-copy parsing when requested.
#[cfg(all(
    target_arch = "bpf",
    not(any(feature = "gki", feature = "udp-socket-object"))
))]
mod embedded_udp {
    const LEN: usize = include_bytes!(env!("XUDAO_UDP_SOCKET_ELF")).len();

    #[repr(C, align(8))]
    struct Object([u8; LEN]);

    #[used]
    #[unsafe(link_section = "xudao_udp_elf")]
    #[unsafe(no_mangle)]
    static XUDAO_UDP_ELF: Object = Object(*include_bytes!(env!("XUDAO_UDP_SOCKET_ELF")));
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
