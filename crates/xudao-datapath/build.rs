//! Resolve and embed the eBPF classifier object.
//!
//! The object is the only eBPF bytecode the loader may ever load. When the
//! `ebpf` feature is off, or when no object was built, this writes a
//! zero-length fallback so ordinary development builds still compile; the
//! runtime then reports `ebpf.unavailable.object` and falls back to TPROXY/TUN.

#[path = "src/build_support.rs"]
mod build_support;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use build_support::{
    EMBEDDED_FILE, OBJECT_ENV, ObjectSelection, conventional_object_path, embeds_object,
    select_object, write_binding, write_empty_object,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("xudao-datapath build failed: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    println!("cargo:rerun-if-env-changed={OBJECT_ENV}");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/build_support.rs");

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or("CARGO_MANIFEST_DIR is not set")?);
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| manifest_dir.clone());
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?);
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let feature_enabled = env::var_os("CARGO_FEATURE_EBPF").is_some();
    // The loader and aya are Linux-only. Another target may enable the CLI
    // feature through its default set, but must not require an object or warn.
    let embed = embeds_object(&target_os, feature_enabled);

    let selection = if embed {
        let conventional = conventional_object_path(&workspace_root);
        println!("cargo:rerun-if-changed={}", conventional.display());

        let explicit = env::var_os(OBJECT_ENV);
        if let Some(value) = explicit.as_deref()
            && !value.is_empty()
        {
            let path = Path::new(value);
            let path = if path.is_relative() {
                workspace_root.join(path)
            } else {
                path.to_path_buf()
            };
            println!("cargo:rerun-if-changed={}", path.display());
        }

        select_object(explicit.as_deref(), &workspace_root)?
    } else {
        ObjectSelection::Empty
    };

    let object_len = match selection {
        ObjectSelection::Embedded(source) => {
            let destination = out_dir.join(EMBEDDED_FILE);
            fs::copy(&source, &destination).map_err(|error| {
                format!(
                    "cannot copy eBPF object `{}` to `{}`: {error}",
                    source.display(),
                    destination.display()
                )
            })?;
            let length = fs::metadata(&destination)
                .map_err(|error| format!("cannot inspect copied eBPF object: {error}"))?
                .len();
            usize::try_from(length)
                .map_err(|_| "copied eBPF object is too large for this platform".to_string())?
        }
        ObjectSelection::Empty => {
            write_empty_object(&out_dir)
                .map_err(|error| format!("cannot write empty eBPF object: {error}"))?;
            if embed {
                println!(
                    "cargo:warning=no eBPF object found at {} (set {OBJECT_ENV} to override); \
                     the ebpf feature will report ebpf.unavailable.object and fall back",
                    conventional_object_path(&workspace_root).display()
                );
            }
            0
        }
    };

    write_binding(&out_dir, object_len)
        .map_err(|error| format!("cannot write the embedded object binding: {error}"))
}
