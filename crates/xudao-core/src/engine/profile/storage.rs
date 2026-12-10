use std::fs::{DirBuilder, File};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, open, openat, renameat, unlinkat};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub(super) const SELECTED: SnapshotFile = SnapshotFile {
    name: "selected.json",
    limit: 8 << 20,
};
pub(super) const FAKE_IP: SnapshotFile = SnapshotFile {
    name: "fake-ip.json",
    limit: 32 << 20,
};
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub(super) struct SnapshotFile {
    name: &'static str,
    pub(super) limit: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot<T> {
    version: u32,
    data: T,
}

#[derive(Clone)]
pub struct ProfileStore {
    base: PathBuf,
}

impl ProfileStore {
    pub fn new(data_directory: &Path) -> Self {
        let base = if data_directory == Path::new("/etc/xudao") {
            PathBuf::from("/var/lib/xudao")
        } else {
            data_directory.to_owned()
        };
        Self { base }
    }

    // The operator chooses the base. Pin the private child and address every snapshot relative to it.
    fn directory(&self, create: bool) -> io::Result<File> {
        if create {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.base)?;
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let base = open(&self.base, flags, Mode::empty())?;
        if create {
            match mkdirat(&base, "profile", Mode::RWXU) {
                Ok(()) => rustix::fs::fsync(&base)?,
                Err(Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let dir = File::from(openat(
            base,
            "profile",
            flags | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        check_private(&dir)?;
        Ok(dir)
    }

    pub(super) fn read<T: DeserializeOwned>(&self, spec: SnapshotFile) -> io::Result<Option<T>> {
        let file = (|| -> io::Result<File> {
            let dir = self.directory(false)?;
            let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
            Ok(File::from(openat(dir, spec.name, flags, Mode::empty())?))
        })();
        let file = match file {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let metadata = check_private(&file)?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > spec.limit as u64 {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take(spec.limit as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > spec.limit {
            return Err(invalid());
        }
        let snapshot: Snapshot<T> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if snapshot.version != 1 {
            return Err(invalid());
        }
        Ok(Some(snapshot.data))
    }

    pub(super) fn write<T: Serialize>(&self, spec: SnapshotFile, data: &T) -> io::Result<()> {
        let dir = self.directory(true)?;
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temporary = format!(".{}.{}.{}", spec.name, std::process::id(), sequence);
        let flags =
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let file = File::from(openat(
            &dir,
            temporary.as_str(),
            flags,
            Mode::RUSR | Mode::WUSR,
        )?);
        let publish = || -> io::Result<()> {
            let mut output = BufWriter::new(&file);
            let writer = LimitedWriter {
                output: &mut output,
                remaining: spec.limit,
            };
            serde_json::to_writer(writer, &Snapshot { version: 1, data })
                .map_err(io::Error::other)?;
            output.flush()?;
            file.sync_all()?;
            renameat(&dir, temporary.as_str(), &dir, spec.name)?;
            dir.sync_all()
        };
        let result = publish();
        if result.is_err() {
            let _ = unlinkat(&dir, temporary.as_str(), AtFlags::empty());
        }
        result
    }

    pub(super) fn remove(&self, spec: SnapshotFile) -> io::Result<()> {
        let dir = match self.directory(false) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        match unlinkat(&dir, spec.name, AtFlags::empty()) {
            Ok(()) => dir.sync_all(),
            Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

fn check_private(file: &File) -> io::Result<std::fs::Metadata> {
    let metadata = file.metadata()?;
    if metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "profile requires private ownership and permissions",
        ));
    }
    Ok(metadata)
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or oversized profile snapshot",
    )
}

struct LimitedWriter<W> {
    output: W,
    remaining: usize,
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() > self.remaining {
            return Err(invalid());
        }
        let n = self.output.write(buffer)?;
        self.remaining -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_and_custom_profile_directories() {
        assert_eq!(
            ProfileStore::new(Path::new("/etc/xudao/")).base,
            Path::new("/var/lib/xudao")
        );
        assert_eq!(
            ProfileStore::new(Path::new("settings")).base,
            Path::new("settings")
        );
    }
}
