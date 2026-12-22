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
#[cfg(any(
    test,
    all(
        target_arch = "bpf",
        not(any(feature = "tcp-socket-object", feature = "udp-socket-object"))
    )
))]
pub(crate) mod parser;

#[cfg(test)]
mod test_frame;
#[cfg(all(test, feature = "kernel-test", target_os = "linux"))]
mod test_run;

#[cfg(all(
    target_arch = "bpf",
    any(
        all(
            feature = "gki",
            any(feature = "tcp-socket-object", feature = "udp-socket-object")
        ),
        all(feature = "tcp-socket-object", feature = "udp-socket-object")
    )
))]
compile_error!("build the GKI, TCP socket and UDP socket objects separately");

#[cfg(all(
    target_arch = "bpf",
    not(any(feature = "tcp-socket-object", feature = "udp-socket-object"))
))]
pub mod classifier;

#[cfg(any(
    test,
    all(
        target_arch = "bpf",
        not(any(
            feature = "gki",
            feature = "tcp-socket-object",
            feature = "udp-socket-object"
        ))
    )
))]
pub mod local_tcp;
#[cfg(any(
    test,
    all(
        target_arch = "bpf",
        any(feature = "tcp-socket-object", feature = "udp-socket-object")
    )
))]
mod loopback;
#[cfg(any(test, all(target_arch = "bpf", feature = "tcp-socket-object")))]
mod tcp_socket;
#[cfg(any(test, all(target_arch = "bpf", feature = "udp-socket-object")))]
mod udp_socket;

// Aya creates every map in a loaded ELF. Keep each socket ELF opaque to the
// classifier loader and aligned for zero-copy parsing when requested.
#[cfg(all(
    target_arch = "bpf",
    not(any(
        feature = "gki",
        feature = "tcp-socket-object",
        feature = "udp-socket-object"
    ))
))]
mod embedded_sockets {
    #[repr(C, align(8))]
    struct Object<const N: usize>([u8; N]);

    const UDP_LEN: usize = include_bytes!(env!("XUDAO_UDP_SOCKET_ELF")).len();
    const TCP_LEN: usize = include_bytes!(env!("XUDAO_TCP_SOCKET_ELF")).len();

    #[used]
    #[unsafe(link_section = "xudao_udp_elf")]
    #[unsafe(no_mangle)]
    static XUDAO_UDP_ELF: Object<UDP_LEN> = Object(*include_bytes!(env!("XUDAO_UDP_SOCKET_ELF")));

    #[used]
    #[unsafe(link_section = "xudao_tcp_elf")]
    #[unsafe(no_mangle)]
    static XUDAO_TCP_ELF: Object<TCP_LEN> = Object(*include_bytes!(env!("XUDAO_TCP_SOCKET_ELF")));
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
