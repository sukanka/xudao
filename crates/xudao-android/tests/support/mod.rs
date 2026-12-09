//! Shared helpers for the disposable network-namespace tests.
//!
//! `unshare --user --map-root-user --net` is not available to an ordinary test
//! process, so each test re-executes its own binary inside a fresh namespace.

#![allow(dead_code)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

/// Set in the child process so it can prove it has its own network namespace.
pub const PARENT_NETNS: &str = "XUDAO_ANDROID_TUN_PARENT_NETNS";

/// Re-execute `test_name` inside a disposable user and network namespace.
///
/// Returns `true` in the child, which should then run the test body. Returns
/// `false` in the parent after the child passed, and panics if the child
/// failed.
pub fn enter_netns(test_name: &str) -> bool {
    let netns = std::fs::read_link("/proc/self/ns/net").expect("read the network namespace");

    if let Some(parent_netns) = std::env::var_os(PARENT_NETNS) {
        assert_ne!(
            netns.as_os_str(),
            parent_netns,
            "test needs a separate network namespace"
        );
        return true;
    }

    let status = Command::new("timeout")
        .args([
            "--kill-after=1s",
            "30s",
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
        ])
        .arg(std::env::current_exe().expect("current test binary"))
        .args(["--exact", test_name, "--ignored", "--nocapture"])
        .env(PARENT_NETNS, netns)
        .status()
        .expect("start the test in a disposable network namespace");
    assert!(status.success(), "namespace test failed: {status}");
    false
}

/// Open `/dev/net/tun` and attach a non-persistent TUN device with `IFF_NO_PI`,
/// so packets are raw IP without the 4-byte packet-information header.
pub fn open_tun(name: &str) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    // SAFETY: zero is a valid initial representation of the C ifreq fields.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags =
        (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
    // SAFETY: `file` owns the TUN descriptor and `request` is a writable ifreq
    // with a NUL-terminated name and initialized flags for TUNSETIFF.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Run `ip` with `args` and fail on a non-zero exit status.
pub fn ip(args: &[&str]) {
    let output = Command::new("ip").args(args).output().expect("run ip");
    assert!(
        output.status.success(),
        "ip {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Turn off checksum offload when `ethtool` exists.
///
/// A TUN device may hand over packets whose transport checksum was not
/// computed in software. The strict parser validates checksums, so the test
/// removes offload when it can; without `ethtool` the device defaults are used.
pub fn disable_checksum_offload(name: &str) {
    let _ = Command::new("ethtool")
        .args(["-K", name, "tx", "off", "rx", "off"])
        .output();
}
