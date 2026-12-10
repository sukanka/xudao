//! File access for a private, embedded configuration snapshot.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
#[cfg(any(target_os = "android", target_os = "linux"))]
use std::path::PathBuf;
use std::sync::Arc;

use crate::ConfigError;

/// Opens a local input relative to the embedder's trusted directory. The
/// returned descriptor must already have passed ownership, type and mode checks.
pub type PrivateFileOpener = dyn Fn(&Path) -> io::Result<File> + Send + Sync;

#[derive(Clone)]
pub(crate) struct PrivateFiles(pub(crate) Arc<PrivateFileOpener>);

impl PartialEq for PrivateFiles {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for PrivateFiles {}

pub(crate) fn bounded_bytes(file: File, path: &Path, limit: u64) -> Result<Vec<u8>, ConfigError> {
    let read_error = |source| ConfigError::Read {
        path: path.into(),
        source,
    };
    let size = file.metadata().map_err(read_error)?.len();
    if size > limit {
        return Err(ConfigError::TooLarge {
            path: path.into(),
            size,
            limit,
        });
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() as u64 > limit {
        return Err(ConfigError::TooLarge {
            path: path.into(),
            size: bytes.len() as u64,
            limit,
        });
    }
    Ok(bytes)
}

impl PrivateFiles {
    pub(crate) fn open(&self, path: &Path) -> Result<File, ConfigError> {
        (self.0)(path).map_err(|source| ConfigError::Read {
            path: path.into(),
            source,
        })
    }

    pub(crate) fn read(&self, path: &Path, limit: u64) -> Result<Vec<u8>, ConfigError> {
        bounded_bytes(self.open(path)?, path, limit)
    }
}

/// Keep approved geo descriptors alive across engine and DNS snapshot builds.
/// Those consumers accept paths and can open a database after parsing returns.
#[derive(Clone, Default)]
pub(crate) struct GeoDescriptors(Vec<Arc<File>>);

impl PartialEq for GeoDescriptors {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.iter().zip(&other.0).all(|(a, b)| Arc::ptr_eq(a, b))
    }
}

impl Eq for GeoDescriptors {}

impl GeoDescriptors {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
impl GeoDescriptors {
    pub(crate) fn pin(
        &mut self,
        files: &PrivateFiles,
        base: &Path,
        explicit: Option<&Path>,
        names: &[&str],
    ) -> Result<Option<PathBuf>, ConfigError> {
        use std::os::fd::AsRawFd;

        let open = |path: &Path| -> Result<Option<File>, ConfigError> {
            match (files.0)(path) {
                Ok(file) => {
                    let size = file
                        .metadata()
                        .map_err(|source| ConfigError::Read {
                            path: path.into(),
                            source,
                        })?
                        .len();
                    let limit = crate::geo::MAX_GEO_FILE_BYTES;
                    if size > limit {
                        return Err(ConfigError::TooLarge {
                            path: path.into(),
                            size,
                            limit,
                        });
                    }
                    Ok(Some(file))
                }
                Err(source) if explicit.is_none() && source.kind() == io::ErrorKind::NotFound => {
                    Ok(None)
                }
                Err(source) => Err(ConfigError::Read {
                    path: path.into(),
                    source,
                }),
            }
        };
        let file = if let Some(path) = explicit {
            open(&base.join(path))?
        } else {
            let mut found = None;
            for name in names {
                found = open(&base.join(name))?;
                if found.is_some() {
                    break;
                }
            }
            found
        };
        Ok(file.map(|file| {
            let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
            // Pin both databases before sharing this snapshot with consumers.
            self.0.push(Arc::new(file));
            path
        }))
    }
}
