//! The embedded eBPF object produced by `build.rs`.
//!
//! The generated module declares an eight-byte-aligned wrapper around
//! `include_bytes!`, so aya can parse the ELF without copying. An empty slice
//! is emitted when no object was built; the loader reports
//! `ebpf.unavailable.object` and callers fall back to TPROXY/TUN.

include!(concat!(env!("OUT_DIR"), "/ebpf_object.rs"));

/// The embedded object bytes.
pub(crate) fn object() -> &'static [u8] {
    &EBPF_OBJECT.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_object_is_eight_byte_aligned() {
        let address = object().as_ptr() as usize;
        assert_eq!(address % 8, 0, "embedded object is not eight-byte aligned");
    }
}
