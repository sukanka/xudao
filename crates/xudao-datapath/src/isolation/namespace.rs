use std::fs::{self, File};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};

use nix::unistd::{getresgid, getresuid};

// Linux capability ABI v3 uses two 32-bit words, each with effective,
// permitted and inheritable masks. PID zero selects just the calling thread.
const CAP_HEADER: [u32; 2] = [0x2008_0522, 0];
const CAP_SETPCAP: u32 = 8;
const CAP_NET_ADMIN: u32 = 12;

pub(super) fn caller() -> io::Result<(u32, u32)> {
    let uid = getresuid()?;
    let gid = getresgid()?;
    let mut header = CAP_HEADER;
    let mut caps = [[0_u32; 3]; 2];
    // SAFETY: The writable header and both v3 capability words live through capget.
    if unsafe { libc::syscall(libc::SYS_capget, header.as_mut_ptr(), caps.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Effective and ambient are subsets of permitted. A desktop login may
    // have inert inheritable bits, which we replace before executing helpers.
    if uid.real.is_root()
        || uid.real != uid.effective
        || uid.real != uid.saved
        || gid.real.as_raw() == 0
        || gid.real != gid.effective
        || gid.real != gid.saved
        || caps.iter().any(|word| word[1] != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "isolated exec requires an unprivileged login user",
        ));
    }
    Ok((uid.real.as_raw(), gid.real.as_raw()))
}

fn prctl(option: libc::c_int, arg: u32, value: u32) -> io::Result<()> {
    // SAFETY: These prctl operations take scalar values and zero reserved words.
    if unsafe {
        libc::prctl(
            option,
            libc::c_ulong::from(arg),
            libc::c_ulong::from(value),
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn no_new_privs() -> io::Result<()> {
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)
}

fn set_caps(permitted: u32, inheritable: u32) -> io::Result<()> {
    let caps = [[permitted, permitted, inheritable], [0; 3]];
    // SAFETY: Both arrays have the Linux v3 layout and are read only during capset.
    if unsafe { libc::syscall(libc::SYS_capset, CAP_HEADER.as_ptr(), caps.as_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unshare(flags: libc::c_int) -> io::Result<()> {
    // SAFETY: Only the single-threaded re-exec helper changes namespaces.
    if unsafe { libc::unshare(flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_map(path: &str, value: &str) -> io::Result<()> {
    File::options()
        .write(true)
        .open(path)?
        .write_all(value.as_bytes())
}

fn ip_path() -> io::Result<&'static str> {
    // Host root can already be unmapped in an enclosing user namespace.
    // Require the system directory's owner and never search the caller's PATH.
    let system = fs::metadata("/usr")?.uid();
    for path in ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"] {
        if let Ok(meta) = fs::metadata(path)
            && meta.is_file()
            && meta.uid() == system
            && system != rustix::process::getuid().as_raw()
            && meta.mode() & 0o6022 == 0
        {
            return Ok(path);
        }
    }
    Err(io::Error::other("trusted iproute2 executable unavailable"))
}

pub(super) fn drop_bounding_set() -> io::Result<()> {
    let last = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse::<u32>()
        .map_err(io::Error::other)?;
    for cap in 0..=last {
        prctl(libc::PR_CAPBSET_DROP, cap, 0)?;
    }
    Ok(())
}

pub(super) fn clear_capabilities() -> io::Result<()> {
    // Clearing permitted and inheritable also clears the ambient set.
    set_caps(0, 0)
}

fn configure_links(ip: &str) -> io::Result<()> {
    // Nonzero mapped UIDs lose capabilities at exec. Pass only NET_ADMIN
    // in the new user namespace to ip, and empty the bounding set for good.
    let admin = 1 << CAP_NET_ADMIN;
    set_caps(admin | 1 << CAP_SETPCAP, admin)?;
    prctl(
        libc::PR_CAP_AMBIENT,
        libc::PR_CAP_AMBIENT_RAISE as u32,
        CAP_NET_ADMIN,
    )?;
    drop_bounding_set()?;
    set_caps(admin, admin)?;
    for args in [
        &["link", "set", "dev", "lo", "up"][..],
        &["link", "set", "dev", "xudao0", "mtu", "1500", "up"],
        &["-4", "address", "add", "192.0.2.1/32", "dev", "xudao0"],
        &[
            "-6",
            "address",
            "add",
            "fd00::1/128",
            "dev",
            "xudao0",
            "nodad",
        ],
        &["-4", "route", "add", "default", "dev", "xudao0"],
        &["-6", "route", "add", "default", "dev", "xudao0"],
    ] {
        let status = Command::new(ip)
            .env_clear()
            .stdin(Stdio::null())
            .args(args)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "ip {} failed ({status})",
                args.join(" ")
            )));
        }
    }
    clear_capabilities()
}

pub(super) fn setup((uid, gid): (u32, u32), dns: IpAddr) -> io::Result<File> {
    let ip = ip_path()?;
    no_new_privs()?;
    unshare(libc::CLONE_NEWUSER)?;
    write_map("/proc/self/uid_map", &format!("{uid} {uid} 1\n"))?;
    write_map("/proc/self/setgroups", "deny\n")?;
    write_map("/proc/self/gid_map", &format!("{gid} {gid} 1\n"))?;
    unshare(libc::CLONE_NEWNS | libc::CLONE_NEWNET)?;
    super::resolver::install(dns)?;
    let tun = crate::tun::open_isolated_tun()?;
    configure_links(ip)?;
    Ok(tun)
}
