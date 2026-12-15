//! Resolver overrides are confined to the helper's private mount namespace.

use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Seek, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const RESTRICT: libc::c_ulong = libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV;

fn mount(source: &str, target: &str, flags: libc::c_ulong, options: &CStr) -> io::Result<()> {
    let source = CString::new(source)?;
    let target = CString::new(target)?;
    // SAFETY: All pointers are live NUL-terminated strings. The kernel ignores
    // the filesystem type for propagation, bind and remount operations.
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            c"tmpfs".as_ptr(),
            flags,
            options.as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn stage(name: &CStr, path: &str, contents: &[u8]) -> io::Result<fs::Metadata> {
    // SAFETY: name is a valid C string and both flags are supported by memfd_create.
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned a new descriptor owned solely by this File.
    let mut mem = unsafe { File::from_raw_fd(fd) };
    mem.write_all(contents)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: F_ADD_SEALS takes a live descriptor and an integer bitmask.
    if unsafe { libc::fcntl(mem.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Linux rejects binding a memfd's internal kernel mount (EINVAL). Give
    // the sealed contents a named inode in our private, memory-only tmpfs.
    mem.rewind()?;
    let mut file = File::create_new(path)?;
    io::copy(&mut mem, &mut file)?;
    file.metadata()
}

fn mask(source: &str, target: &str) -> io::Result<()> {
    if Path::new(target).try_exists()? {
        mount(source, target, libc::MS_BIND, c"")?;
    }
    Ok(())
}

pub(super) fn install(dns: IpAddr) -> io::Result<()> {
    mount("none", "/", libc::MS_REC | libc::MS_PRIVATE, c"")?;
    mount("tmpfs", "/tmp", RESTRICT, c"mode=0700,size=64k")?;
    let resolv = stage(
        c"resolv.conf",
        "/tmp/resolv.conf",
        format!("nameserver {dns}\n").as_bytes(),
    )?;
    let nss = stage(
        c"nsswitch.conf",
        "/tmp/nsswitch.conf",
        b"hosts: files dns\n",
    )?;
    fs::create_dir("/tmp/empty")?;
    fs::create_dir("/tmp/resolve")?;
    // Mask the directory first, keeping systemd's usual symlink targets valid
    // without ever creating a missing file in the host's /run or /etc.
    for name in ["resolv.conf", "stub-resolv.conf"] {
        fs::hard_link("/tmp/resolv.conf", format!("/tmp/resolve/{name}"))?;
    }
    File::create_new("/tmp/masked")?;
    mount(
        "none",
        "/tmp",
        RESTRICT | libc::MS_REMOUNT | libc::MS_RDONLY,
        c"",
    )?;
    mask("/tmp/resolve", "/run/systemd/resolve")?;
    for base in ["/run", "/var/run"] {
        mask("/tmp/empty", &format!("{base}/nscd"))?;
        mask("/tmp/masked", &format!("{base}/.nscd_socket"))?;
        mask("/tmp/masked", &format!("{base}/dbus/system_bus_socket"))?;
    }
    mount("/tmp/resolv.conf", "/etc/resolv.conf", libc::MS_BIND, c"")?;
    mount(
        "/tmp/nsswitch.conf",
        "/etc/nsswitch.conf",
        libc::MS_BIND,
        c"",
    )?;
    // SAFETY: The target is a static C string naming our private staging mount.
    if unsafe { libc::umount2(c"/tmp".as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // A symlink into the staging mount must never expose the host file again.
    for (path, expected) in [("/etc/resolv.conf", resolv), ("/etc/nsswitch.conf", nss)] {
        let actual = fs::metadata(path)?;
        if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
            return Err(io::Error::other("private resolver mount is not visible"));
        }
    }
    Ok(())
}
