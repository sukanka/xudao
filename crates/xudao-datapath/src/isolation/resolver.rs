//! Resolver overrides are confined to the helper's private mount namespace.

use std::ffi::{CStr, CString};
use std::fs::{self, File, Permissions};
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

const RESTRICT: libc::c_ulong = libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV;
const RBIND: libc::c_ulong = libc::MS_BIND | libc::MS_REC;
const MAX_NSS_BYTES: usize = 64 * 1024;
const HOSTS: &[u8] = b"hosts: files dns\n";

fn mount(
    source: impl AsRef<Path>,
    target: impl AsRef<Path>,
    flags: libc::c_ulong,
    options: &CStr,
) -> io::Result<()> {
    let source = CString::new(source.as_ref().as_os_str().as_bytes())?;
    let target = CString::new(target.as_ref().as_os_str().as_bytes())?;
    // SAFETY: All strings live through mount. For tmpfs and overlay the source
    // names the filesystem type too. Other operations ignore the type.
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            source.as_ptr(),
            flags,
            options.as_ptr().cast(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn nsswitch(input: impl Read) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    input
        .take(MAX_NSS_BYTES as u64 + 1)
        .read_to_end(&mut contents)?;
    if contents.len() > MAX_NSS_BYTES || contents.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized or invalid /etc/nsswitch.conf",
        ));
    }

    let mut result = Vec::with_capacity(contents.len() + HOSTS.len());
    let mut replaced = false;
    let mut continued = false;
    for line in contents.split_inclusive(|&b| b == b'\n') {
        let hosts = line
            .iter()
            .position(|&b| b == b':')
            .is_some_and(|i| line[..i].trim_ascii().eq_ignore_ascii_case(b"hosts"));
        if hosts || continued {
            if !replaced {
                result.extend_from_slice(HOSTS);
                replaced = true;
            }
            continued = !line.contains(&b'#') && line.trim_ascii_end().ends_with(b"\\");
        } else {
            result.extend_from_slice(line);
        }
    }
    if !replaced {
        // A trailing continuation in another database must not consume hosts.
        result.splice(..0, HOSTS.iter().copied());
    }
    Ok(result)
}

fn etc_has_submounts() -> io::Result<bool> {
    // The fifth mountinfo field is the mount point. No decoding is needed
    // to match the literal prefix, including for non-UTF-8 file names.
    Ok(fs::read("/proc/self/mountinfo")?
        .split(|&b| b == b'\n')
        .any(|line| {
            line.split(|&b| b == b' ')
                .nth(4)
                .is_some_and(|p| p.starts_with(b"/etc/"))
        }))
}

fn bind_etc_entries() -> io::Result<()> {
    // OverlayFS cannot clone a lower layer with locked submounts inherited
    // from another user namespace (e.g. container /etc/hosts). Reproduce the
    // visible top level instead, keeping nested mounts and relative links.
    for entry in fs::read_dir("/etc")? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "resolv.conf" || name == "nsswitch.conf" {
            continue;
        }
        let target = Path::new("/tmp/etc").join(name);
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            symlink(fs::read_link(entry.path())?, target)?;
            continue;
        }
        if kind.is_dir() {
            fs::create_dir(&target)?;
        } else {
            File::create_new(&target)?;
        }
        mount(entry.path(), target, RBIND, c"")?;
    }
    Ok(())
}

fn seal_staging() -> io::Result<()> {
    let attr = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_RDONLY | libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: The static path and initialized mount_attr live through the syscall.
    if unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            c"/tmp".as_ptr(),
            libc::AT_RECURSIVE,
            &attr,
            size_of::<libc::mount_attr>(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn install(dns: IpAddr) -> io::Result<()> {
    mount("none", "/", libc::MS_REC | libc::MS_PRIVATE, c"")?;
    let cwd = std::env::current_dir()?;
    let nss = nsswitch(File::open("/etc/nsswitch.conf")?)?;
    mount("tmpfs", "/tmp", RESTRICT, c"mode=0700,size=256k")?;
    for dir in ["/tmp/etc", "/tmp/run", "/tmp/run/user"] {
        fs::create_dir(dir)?;
        fs::set_permissions(dir, Permissions::from_mode(0o755))?;
    }
    // Seal the isolation marker with the private /run so nested supervisors
    // cannot publish namespaces that host clients cannot join.
    File::create_new("/tmp/run/.xudao-isolated")?.set_permissions(Permissions::from_mode(0o444))?;
    fs::write("/tmp/etc/resolv.conf", format!("nameserver {dns}\n"))?;
    fs::write("/tmp/etc/nsswitch.conf", nss)?;
    for file in ["/tmp/etc/resolv.conf", "/tmp/etc/nsswitch.conf"] {
        fs::set_permissions(file, Permissions::from_mode(0o444))?;
    }
    let submounts = etc_has_submounts()?;
    if submounts {
        bind_etc_entries()?;
    }
    seal_staging()?;

    // Individual file mounts disappear when the host atomically replaces the
    // underlying names. Both views own the directory entries themselves.
    if submounts {
        mount("/tmp/etc", "/etc", RBIND, c"")?;
    } else {
        mount(
            "overlay",
            "/etc",
            libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID,
            c"lowerdir=/tmp/etc:/etc,userxattr",
        )?;
    }
    // Attach the writable desktop session after sealing the staging tree.
    if Path::new("/run/user").try_exists()? {
        mount("/run/user", "/tmp/run/user", RBIND, c"")?;
    }
    mount("/tmp/run", "/run", RBIND, c"")?;
    // SAFETY: The static path names our private staging mount and its submounts.
    if unsafe { libc::umount2(c"/tmp".as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if fs::symlink_metadata("/var/run")?.is_dir() {
        mount("/run", "/var/run", RBIND, c"")?;
    } else if fs::canonicalize("/var/run")? != Path::new("/run") {
        return Err(io::Error::other("/var/run does not resolve to /run"));
    }
    // An inherited cwd under a covered directory still references the old tree.
    if cwd.starts_with("/etc") || cwd.starts_with("/run") || cwd.starts_with("/var/run") {
        std::env::set_current_dir(cwd)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_only_hosts_including_continuations_and_duplicates() -> io::Result<()> {
        let input = b"# hosts: example\npasswd: files \\\n  systemd\n\tHosts : resolve \\\r\n  mdns \\\n  dns\nhosts: nis # \\\ngroup: files [SUCCESS=merge] systemd";
        assert_eq!(
            nsswitch(&input[..])?,
            b"# hosts: example\npasswd: files \\\n  systemd\nhosts: files dns\ngroup: files [SUCCESS=merge] systemd"
        );
        Ok(())
    }

    #[test]
    fn supplies_missing_hosts_and_rejects_invalid_input() -> io::Result<()> {
        assert_eq!(
            nsswitch(&b"passwd: files"[..])?,
            b"hosts: files dns\npasswd: files"
        );
        assert!(nsswitch(&b"hosts: dns\0"[..]).is_err());
        assert!(nsswitch(io::repeat(b' ').take(MAX_NSS_BYTES as u64 + 1)).is_err());
        Ok(())
    }
}
