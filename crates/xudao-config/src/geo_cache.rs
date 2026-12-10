use std::fs::{File, Metadata};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, flock, mkdirat, open, openat, renameat, unlinkat,
};
use rustix::io::Errno;

use crate::ConfigError;
use crate::fetch::{SYSTEM_CONFIG_DIR, resolve_http_cache_path};
use crate::geo::MAX_GEO_FILE_BYTES;

const DIRECTORY: &str = ".xudao-geo";
const BUNDLE: &str = "databases.v1";
const STAGE: &str = ".staged";
const LOCK: &str = ".lock";
const MAGIC: &[u8; 8] = b"XUDAOG01";
const ENTRY_BYTES: usize = 48;
const HEADER_BYTES: usize = MAGIC.len() + 2 * ENTRY_BYTES;
const DIRECTORY_FLAGS: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

fn cache_error() -> ConfigError {
    ConfigError::Invalid("could not access the managed geo cache [geo-cache-io]".into())
}

fn conflict() -> ConfigError {
    ConfigError::Invalid("managed geo cache changed during validation [geo-cache-conflict]".into())
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GeoCache {
    root: PathBuf,
}

impl GeoCache {
    pub(crate) fn new(base: &Path) -> Result<Self, ConfigError> {
        if base == Path::new(SYSTEM_CONFIG_DIR) {
            return Self::from_resolved_base(base);
        }
        // Recognize aliases to the packaged layout and keep custom writes
        // outside /etc. Open the resolved path component by component below.
        let absolute = std::path::absolute(base).map_err(|_| cache_error())?;
        let mut ancestor = absolute.as_path();
        let mut missing = Vec::new();
        let mut base = loop {
            match ancestor.canonicalize() {
                Ok(path) => break path,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    missing.push(ancestor.file_name().ok_or_else(cache_error)?);
                    ancestor = ancestor.parent().ok_or_else(cache_error)?;
                }
                Err(_) => return Err(cache_error()),
            }
        };
        base.extend(missing.into_iter().rev());
        Self::from_resolved_base(&base)
    }

    fn from_resolved_base(base: &Path) -> Result<Self, ConfigError> {
        let path = resolve_http_cache_path(Some(base), Path::new(DIRECTORY))?;
        let root = path.parent().ok_or_else(cache_error)?.to_path_buf();
        if root.starts_with("/etc") {
            return Err(ConfigError::Invalid(
                "managed geo cache requires a writable data directory outside /etc [geo-cache-path]"
                    .into(),
            ));
        }
        Ok(Self { root })
    }

    pub(crate) fn check_input(&self, path: &Path) -> Result<(), ConfigError> {
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        let namespace = self.root.join(DIRECTORY);
        let absolute = std::path::absolute(path).map_err(|_| cache_error())?;
        let mut normalized = PathBuf::from("/");
        for part in absolute.components() {
            match part {
                Component::Normal(name) => normalized.push(name),
                Component::ParentDir => {
                    normalized.pop();
                }
                _ => {}
            }
        }
        if normalized.starts_with(&namespace)
            || absolute.ancestors().any(|ancestor| {
                ancestor
                    .canonicalize()
                    .is_ok_and(|path| path.starts_with(&namespace))
            })
        {
            return Err(ConfigError::Invalid(
                "an input path overlaps the managed geo namespace [geo-cache-path]".into(),
            ));
        }
        Ok(())
    }

    fn directory(&self, create: bool) -> Result<Option<File>, ConfigError> {
        // Never follow a substituted symlink, including in the packaged state
        // path. All operations below the private namespace use its open fd.
        let mut dir =
            File::from(open("/", DIRECTORY_FLAGS, Mode::empty()).map_err(|_| cache_error())?);
        for part in self.root.components() {
            if let Component::Normal(name) = part {
                let Some(next) = open_directory(&dir, name, create)? else {
                    return Ok(None);
                };
                dir = next;
            }
        }
        let Some(file) = open_directory(&dir, DIRECTORY.as_ref(), create)? else {
            return Ok(None);
        };
        ensure_private(&file.metadata().map_err(|_| cache_error())?)?;
        Ok(Some(file))
    }

    pub(crate) fn read(&self) -> Result<Option<Arc<GeoBundle>>, ConfigError> {
        match self.directory(false)? {
            Some(dir) => GeoBundle::open(&dir),
            None => Ok(None),
        }
    }

    pub(crate) fn verify(&self, expected: Option<&GeoBundle>) -> Result<(), ConfigError> {
        if self.read()?.as_deref() != expected {
            return Err(conflict());
        }
        Ok(())
    }

    pub(crate) fn stage(
        &self,
        expected: Option<&GeoBundle>,
        downloads: [Option<(GeoEntry, Vec<u8>)>; 2],
    ) -> Result<GeoStage, ConfigError> {
        let dir = self.directory(true)?.ok_or_else(cache_error)?;
        let lock = open_private_file(&dir, LOCK, OFlags::CREATE)?.ok_or_else(cache_error)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
            if error == Errno::WOULDBLOCK {
                conflict()
            } else {
                cache_error()
            }
        })?;
        if GeoBundle::open(&dir)?.as_deref() != expected {
            return Err(conflict());
        }

        // One fixed staging name under the writer lock bounds crash leftovers.
        // Do not follow or remove an unexpected symlink or special file.
        if open_private_file(&dir, STAGE, OFlags::empty())?.is_some() {
            unlinkat(&dir, STAGE, AtFlags::empty()).map_err(|_| cache_error())?;
        }
        let mut file = File::from(
            openat(
                &dir,
                STAGE,
                FILE_FLAGS | OFlags::CREATE | OFlags::EXCL | OFlags::RDWR,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|_| cache_error())?,
        );
        let stage = GeoStage {
            dir,
            _lock: lock,
            pending: true,
        };
        let mut header = [0; HEADER_BYTES];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        for (index, download) in downloads.iter().enumerate() {
            let entry = download
                .as_ref()
                .map(|(entry, _)| *entry)
                .or_else(|| expected.and_then(|bundle| bundle.entry(index)))
                .unwrap_or_default();
            let start = MAGIC.len() + index * ENTRY_BYTES;
            entry.encode(&mut header[start..start + ENTRY_BYTES]);
        }
        file.write_all(&header).map_err(|_| cache_error())?;
        for (index, download) in downloads.into_iter().enumerate() {
            if let Some((_, bytes)) = download {
                file.write_all(&bytes).map_err(|_| cache_error())?;
            } else if let Some(bundle) = expected {
                bundle.copy_to(index, &mut file)?;
            }
        }
        file.sync_all().map_err(|_| cache_error())?;
        // Open and validate using the same path and reader as a later restart.
        drop(file);
        stage.dir.sync_all().map_err(|_| cache_error())?;
        Ok(stage)
    }
}

fn open_directory(
    parent: &File,
    name: &std::ffi::OsStr,
    create: bool,
) -> Result<Option<File>, ConfigError> {
    match openat(parent, name, DIRECTORY_FLAGS, Mode::empty()) {
        Ok(fd) => return Ok(Some(File::from(fd))),
        Err(Errno::NOENT) if !create => return Ok(None),
        Err(Errno::NOENT) => {}
        Err(_) => return Err(cache_error()),
    }
    match mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => parent.sync_all().map_err(|_| cache_error())?,
        Err(Errno::EXIST) => {}
        Err(_) => return Err(cache_error()),
    }
    let fd = openat(parent, name, DIRECTORY_FLAGS, Mode::empty()).map_err(|_| cache_error())?;
    Ok(Some(File::from(fd)))
}

fn ensure_private(metadata: &Metadata) -> Result<(), ConfigError> {
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(cache_error());
    }
    Ok(())
}

fn open_private_file(dir: &File, name: &str, flags: OFlags) -> Result<Option<File>, ConfigError> {
    let file = match openat(dir, name, flags | FILE_FLAGS, Mode::from_raw_mode(0o600)) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(cache_error()),
    };
    let metadata = file.metadata().map_err(|_| cache_error())?;
    ensure_private(&metadata)?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(cache_error());
    }
    Ok(Some(file))
}

#[derive(Clone, Copy, Default)]
pub(crate) struct GeoEntry {
    pub(crate) length: u64,
    pub(crate) fetched: u64,
    pub(crate) source: [u8; 32],
}

impl GeoEntry {
    fn encode(self, bytes: &mut [u8]) {
        bytes[..8].copy_from_slice(&self.length.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.fetched.to_le_bytes());
        bytes[16..].copy_from_slice(&self.source);
    }

    fn decode(bytes: &[u8; ENTRY_BYTES]) -> Self {
        let (length, rest) = bytes.split_at(8);
        let (fetched, source) = rest.split_at(8);
        Self {
            length: u64::from_le_bytes(length.try_into().unwrap_or_default()),
            fetched: u64::from_le_bytes(fetched.try_into().unwrap_or_default()),
            source: source.try_into().unwrap_or_default(),
        }
    }
}

pub(crate) struct GeoBundle {
    file: File,
    identity: (u64, u64),
    entries: [GeoEntry; 2],
}

impl PartialEq for GeoBundle {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

impl Eq for GeoBundle {}

impl GeoBundle {
    fn open(dir: &File) -> Result<Option<Arc<Self>>, ConfigError> {
        open_private_file(dir, BUNDLE, OFlags::empty())?
            .map(Self::decode)
            .transpose()
    }

    fn decode(file: File) -> Result<Arc<Self>, ConfigError> {
        let metadata = file.metadata().map_err(|_| cache_error())?;
        let mut header = [0; HEADER_BYTES];
        file.read_exact_at(&mut header, 0)
            .map_err(|_| cache_error())?;
        let (magic, data) = header.split_at(MAGIC.len());
        let (first, second) = data.split_at(ENTRY_BYTES);
        let entries = [
            GeoEntry::decode(first.try_into().map_err(|_| cache_error())?),
            GeoEntry::decode(second.try_into().map_err(|_| cache_error())?),
        ];
        if magic != MAGIC
            || entries
                .iter()
                .any(|entry| entry.length > MAX_GEO_FILE_BYTES)
            || metadata.len() != HEADER_BYTES as u64 + entries[0].length + entries[1].length
        {
            return Err(ConfigError::Invalid(
                "managed geo cache format is invalid [geo-cache-format]".into(),
            ));
        }
        Ok(Arc::new(Self {
            file,
            identity: (metadata.dev(), metadata.ino()),
            entries,
        }))
    }

    pub(crate) fn entry(&self, index: usize) -> Option<GeoEntry> {
        let entry = self.entries[index];
        (entry.length != 0).then_some(entry)
    }

    fn offset(&self, index: usize) -> u64 {
        HEADER_BYTES as u64
            + self.entries[..index]
                .iter()
                .map(|entry| entry.length)
                .sum::<u64>()
    }

    pub(crate) fn read(&self, index: usize) -> Result<Option<Vec<u8>>, ConfigError> {
        let Some(entry) = self.entry(index) else {
            return Ok(None);
        };
        let mut bytes = vec![0; entry.length as usize];
        self.file
            .read_exact_at(&mut bytes, self.offset(index))
            .map_err(|_| cache_error())?;
        Ok(Some(bytes))
    }

    fn copy_to(&self, index: usize, output: &mut File) -> Result<(), ConfigError> {
        let mut left = self.entries[index].length;
        let mut offset = self.offset(index);
        let mut buffer = [0; 64 * 1024];
        while left != 0 {
            let n = left.min(buffer.len() as u64) as usize;
            self.file
                .read_exact_at(&mut buffer[..n], offset)
                .map_err(|_| cache_error())?;
            output.write_all(&buffer[..n]).map_err(|_| cache_error())?;
            left -= n as u64;
            offset += n as u64;
        }
        Ok(())
    }
}

pub(crate) struct GeoStage {
    dir: File,
    _lock: File,
    pending: bool,
}

impl GeoStage {
    pub(crate) fn bundle(&self) -> Result<Arc<GeoBundle>, ConfigError> {
        let file = open_private_file(&self.dir, STAGE, OFlags::empty())?.ok_or_else(cache_error)?;
        GeoBundle::decode(file)
    }

    pub(crate) fn publish(&mut self, cache: &GeoCache) -> Result<(), ConfigError> {
        let dir = cache.directory(false)?.ok_or_else(conflict)?;
        let current = dir.metadata().map_err(|_| cache_error())?;
        let staged = self.dir.metadata().map_err(|_| cache_error())?;
        if (current.dev(), current.ino()) != (staged.dev(), staged.ino()) {
            return Err(conflict());
        }
        renameat(&self.dir, STAGE, &self.dir, BUNDLE).map_err(|_| cache_error())?;
        self.pending = false;
        // Rename is the commit point. A sync error cannot undo a visible rename.
        let _ = self.dir.sync_all();
        Ok(())
    }
}

impl Drop for GeoStage {
    fn drop(&mut self) {
        if self.pending {
            let _ = unlinkat(&self.dir, STAGE, AtFlags::empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    #[test]
    fn packaged_cache_uses_state_directory_and_other_etc_bases_are_rejected() {
        let cache =
            GeoCache::from_resolved_base(Path::new("/etc/xudao")).expect("resolve packaged layout");
        assert_eq!(cache.root, Path::new("/var/lib/xudao"));
        assert!(GeoCache::from_resolved_base(Path::new("/etc/xudao/subdir")).is_err());
    }

    #[test]
    fn missing_state_roots_are_created_only_when_staging() {
        let directory = tempfile::tempdir().expect("temporary parent directory");
        for relative in ["state", "nested/custom/state"] {
            let base = directory.path().join(relative);
            let cache = GeoCache::new(&base).expect("resolve missing state directory");
            assert!(cache.read().expect("read missing cache").is_none());
            assert!(!base.exists());
            cache
                .stage(None, [None, None])
                .expect("stage in newly created state directory")
                .publish(&cache)
                .expect("publish to new state directory");
            assert!(cache.read().expect("read published cache").is_some());
            assert_eq!(
                fs::metadata(base).expect("state mode").mode() & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn newly_substituted_state_ancestor_is_never_followed() {
        let directory = tempfile::tempdir().expect("temporary parent directory");
        let operator = tempfile::tempdir().expect("operator directory");
        let parent = directory.path().join("absent");
        let cache = GeoCache::new(&parent.join("state")).expect("resolve missing state directory");
        symlink(operator.path(), parent).expect("substitute a state path component");
        assert!(cache.read().is_err());
        assert!(cache.stage(None, [None, None]).is_err());
        assert!(!operator.path().join("state").exists());
    }

    #[test]
    fn managed_symlinks_are_never_followed_or_overwritten() {
        let base = tempfile::tempdir().expect("data directory");
        let operator = tempfile::tempdir().expect("operator directory");
        let input = operator.path().join("operator-input");
        fs::write(&input, b"operator data").expect("write operator data");
        let dir = base.path().join(DIRECTORY);
        symlink(operator.path(), &dir).expect("substitute managed namespace");
        let cache = GeoCache::new(base.path()).expect("resolve custom path");
        assert!(cache.read().is_err());
        fs::remove_file(&dir).expect("remove namespace symlink");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create private namespace");
        symlink(&input, dir.join(BUNDLE)).expect("substitute bundle");
        assert!(cache.read().is_err());
        fs::remove_file(dir.join(BUNDLE)).expect("remove bundle symlink");
        symlink(&input, dir.join(STAGE)).expect("substitute stage");
        assert!(cache.stage(None, [None, None]).is_err());
        assert!(
            fs::symlink_metadata(dir.join(STAGE))
                .expect("stage symlink")
                .is_symlink()
        );
        assert_eq!(
            fs::read(input).expect("read operator input"),
            b"operator data"
        );
    }
}
