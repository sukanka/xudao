//! Pin the registry directory and serialize each name from setup through teardown.

use std::env;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use tokio::io::unix::AsyncFd;

use super::super::{control, monitor, namespace};

fn valid(name: &str) -> bool {
    name.len() <= 64
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn private_dir(path: &Path, uid: u32) -> io::Result<File> {
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = dir.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected a private 0700 runtime directory",
        ));
    }
    Ok(dir)
}

// Linux has no bindat. Resolve all entries relative to the verified, open
// directory even if an ancestor is renamed. This also bounds sun_path length.
fn pinned(dir: &File) -> PathBuf {
    format!("/proc/self/fd/{}", dir.as_raw_fd()).into()
}

pub(super) struct Registry {
    dir: File,
    uid: u32,
}

impl Registry {
    pub fn open() -> io::Result<Self> {
        let (uid, _) = namespace::caller()?;
        let runtime = env::var_os("XDG_RUNTIME_DIR")
            .ok_or_else(|| io::Error::other("XDG_RUNTIME_DIR is required"))?;
        Self::under(Path::new(&runtime), uid)
    }

    fn under(runtime: &Path, uid: u32) -> io::Result<Self> {
        let root = private_dir(runtime, uid)?;
        if !runtime.is_absolute()
            || fs::read_link(pinned(&root))?.as_os_str() != runtime.as_os_str()
        {
            return Err(io::Error::other(
                "XDG_RUNTIME_DIR must be an absolute canonical path",
            ));
        }
        let path = pinned(&root).join("xudao-netns");
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            result => result?,
        }
        Ok(Self {
            dir: private_dir(&path, uid)?,
            uid,
        })
    }

    fn path(&self, name: &str) -> io::Result<PathBuf> {
        if !valid(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid namespace name",
            ));
        }
        Ok(pinned(&self.dir).join(format!("{name}.sock")))
    }

    pub fn names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(pinned(&self.dir))? {
            let file = entry?.file_name();
            if let Some(name) = file.to_str().and_then(|s| s.strip_suffix(".sock"))
                && valid(name)
            {
                names.push(name.to_owned());
            }
        }
        Ok(names)
    }

    fn socket_entry(&self, path: &Path) -> io::Result<Metadata> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() || meta.uid() != self.uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe namespace socket",
            ));
        }
        Ok(meta)
    }

    pub fn connect(&self, name: &str) -> io::Result<OwnedFd> {
        let path = self.path(name)?;
        self.socket_entry(&path)?;
        connect(&path)
    }

    pub fn reserve(self, name: &str) -> io::Result<Reservation> {
        let path = self.path(name)?.with_extension("lock");
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        // SAFETY: The file remains open throughout the nonblocking flock and lease.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
            let error = io::Error::last_os_error();
            return Err(if error.kind() == io::ErrorKind::WouldBlock {
                io::ErrorKind::AlreadyExists.into()
            } else {
                error
            });
        }
        // A competing opener can have the previous, already unlinked lock inode.
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != self.uid
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
            || meta.len() != 0
        {
            return Err(io::Error::other("unsafe namespace lock"));
        }
        let lock = Entry { path, meta };
        for ext in ["sock", "pending"] {
            let path = lock.path.with_extension(ext);
            let meta = match self.socket_entry(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                result => result?,
            };
            // Only a refused connection proves staleness. A full listen queue,
            // a timeout or a protocol mismatch must never displace a service.
            match connect(&path) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    drop(Entry { path, meta })
                }
                Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
                Err(e) => return Err(e),
            }
        }
        Ok(Reservation {
            socket: None,
            lock,
            _file: file,
            registry: self,
        })
    }
}

fn socket() -> io::Result<OwnedFd> {
    Ok(net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?)
}

fn connect(path: &Path) -> io::Result<OwnedFd> {
    let peer = socket()?;
    net::connect(&peer, &SocketAddrUnix::new(path)?)?;
    control::check_peer(peer.as_fd())?;
    Ok(peer)
}

struct Entry {
    path: PathBuf,
    meta: Metadata,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Ok(now) = fs::symlink_metadata(&self.path)
            && (now.dev(), now.ino()) == (self.meta.dev(), self.meta.ino())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// Drop entries before releasing flock and closing the pinned directory.
pub(super) struct Reservation {
    socket: Option<Entry>,
    lock: Entry,
    _file: File,
    registry: Registry,
}

impl Reservation {
    pub fn publish(&mut self) -> io::Result<AsyncFd<OwnedFd>> {
        let listener = socket()?;
        let path = self.lock.path.with_extension("pending");
        net::bind(&listener, &SocketAddrUnix::new(&path)?)?;
        let pending = Entry {
            meta: self.registry.socket_entry(&path)?,
            path,
        };
        net::listen(&listener, super::MAX_CLIENTS as i32)?;
        let listener = monitor(listener)?;
        // link(2) publishes the listening inode atomically without replacement.
        let path = self.lock.path.with_extension("sock");
        fs::hard_link(&pending.path, &path)?;
        self.socket = Some(Entry {
            path,
            meta: pending.meta.clone(),
        });
        Ok(listener)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn names_are_bounded_ascii_components() {
        for name in [
            "",
            ".",
            "..",
            ".hidden",
            "-opt",
            "a/b",
            "x\n",
            "é",
            &"a".repeat(65),
        ] {
            assert!(!valid(name));
        }
        assert!(valid("Blue_1.a-b") && valid(&"a".repeat(64)));
    }

    #[tokio::test]
    async fn reclaim_only_dead_sockets_and_preserve_replacements() -> io::Result<()> {
        let uid = rustix::process::getuid().as_raw();
        let root = env::temp_dir()
            .canonicalize()?
            .join(format!("xudao-registry-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let open = || Registry::under(&root, uid);
        let dir = root.join("xudao-netns");
        symlink(&root, &dir)?;
        assert!(open().is_err());
        fs::remove_file(&dir)?;
        let registry = open()?;
        let path = dir.join("blue.sock");
        let existing = socket()?;
        net::bind(&existing, &SocketAddrUnix::new(&path)?)?;
        net::listen(&existing, 1)?;
        assert!(open()?.reserve("blue").is_err());
        drop(existing);

        let mut reservation = registry.reserve("blue")?;
        assert!(!path.exists());
        let listener = reservation.publish()?;
        assert!(open()?.reserve("blue").is_err());
        let _peer = open()?.connect("blue")?;
        fs::remove_file(&path)?;
        fs::write(&path, "replacement")?;
        drop(listener);
        drop(reservation);
        assert_eq!(fs::read_to_string(&path)?, "replacement");
        assert!(!dir.join("blue.lock").exists());
        fs::remove_dir_all(root)
    }
}
