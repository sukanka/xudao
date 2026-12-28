//! Best-effort storage for HTTP proxy subscription metadata in a versioned
//! `user.` extended attribute bound to the provider source and cached body.
//! Distinguish absent metadata from unavailable storage on plain reload.

use std::path::Path;

#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
use xudao_common::subscription::SubscriptionInfo;

use crate::ProxyProvider;

#[cfg(target_os = "linux")]
use rustix::{
    fd::OwnedFd,
    fs::{FileType, Mode, OFlags, XattrFlags, fgetxattr, fremovexattr, fsetxattr, fstat, open},
};

/// Version is part of the name, so older formats are ignored.
#[cfg(target_os = "linux")]
const ATTR: &str = "user.xudao.subscription.v1";
#[cfg(target_os = "linux")]
const PAYLOAD_BYTES: usize = 32 + 4 * 8;
/// Never follow symlinks or block on special files; require a regular file.
#[cfg(target_os = "linux")]
const OPEN_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// Metadata reader/writer bound to one provider source and body digest.
#[derive(Clone)]
pub(crate) struct SubscriptionCache {
    #[cfg(target_os = "linux")]
    fingerprint: [u8; 32],
}

#[cfg(target_os = "linux")]
impl SubscriptionCache {
    pub(crate) fn new(provider: &ProxyProvider, digest: &[u8; 32]) -> Self {
        let fingerprint = fingerprint(provider, digest);
        Self { fingerprint }
    }

    pub(crate) fn read(&self, path: &Path) -> Result<Option<SubscriptionInfo>, ()> {
        let fd = open_cache(path).ok_or(())?;
        let Some(payload) = read_attribute(&fd)? else {
            return Ok(None);
        };
        let (stored, fields) = payload.split_at(self.fingerprint.len());
        if stored != self.fingerprint.as_slice() {
            return Ok(None);
        }
        let ([upload, download, total, expire], []) = fields.as_chunks::<8>() else {
            return Ok(None);
        };
        Ok(Some(SubscriptionInfo {
            upload: u64::from_le_bytes(*upload),
            download: u64::from_le_bytes(*download),
            total: u64::from_le_bytes(*total),
            expire: u64::from_le_bytes(*expire),
        }))
    }

    pub(crate) fn write(&self, path: &Path, info: Option<SubscriptionInfo>) {
        let Some(fd) = open_cache(path) else {
            return;
        };
        let Some(info) = info else {
            if let Ok(Some(_)) = read_attribute(&fd) {
                let _ = fremovexattr(&fd, ATTR);
            }
            return;
        };
        let payload = self.encode(info);
        if read_attribute(&fd) != Ok(Some(payload)) {
            let _ = fsetxattr(&fd, ATTR, &payload, XattrFlags::empty());
        }
    }

    fn encode(&self, info: SubscriptionInfo) -> [u8; PAYLOAD_BYTES] {
        let mut payload = [0u8; PAYLOAD_BYTES];
        let (stored, fields) = payload.split_at_mut(self.fingerprint.len());
        stored.copy_from_slice(&self.fingerprint);
        let values = [info.upload, info.download, info.total, info.expire];
        for (slot, value) in fields.as_chunks_mut::<8>().0.iter_mut().zip(values) {
            *slot = value.to_le_bytes();
        }
        payload
    }
}

#[cfg(not(target_os = "linux"))]
impl SubscriptionCache {
    pub(crate) fn new(_provider: &ProxyProvider, _digest: &[u8; 32]) -> Self {
        Self {}
    }

    pub(crate) fn read(&self, _path: &Path) -> Result<Option<SubscriptionInfo>, ()> {
        Err(())
    }

    pub(crate) fn write(&self, _path: &Path, _info: Option<SubscriptionInfo>) {}
}

/// Hashes the provider URL, configured headers, and body digest with
/// length-prefixed framing, so no raw identifiers or secrets are persisted.
#[cfg(target_os = "linux")]
fn fingerprint(provider: &ProxyProvider, digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"xudao-subscription-fingerprint-v1");
    match &provider.url {
        Some(url) => {
            hasher.update([1u8]);
            hasher.update((url.len() as u64).to_le_bytes());
            hasher.update(url.as_bytes());
        }
        None => hasher.update([0u8]),
    }
    hasher.update((provider.headers.len() as u64).to_le_bytes());
    for (name, values) in &provider.headers {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((values.len() as u64).to_le_bytes());
        for value in values {
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value.as_bytes());
        }
    }
    hasher.update(digest);
    hasher.finalize().into()
}

#[cfg(target_os = "linux")]
fn open_cache(path: &Path) -> Option<OwnedFd> {
    let fd = open(path, OPEN_FLAGS, Mode::empty()).ok()?;
    let stat = fstat(&fd).ok()?;
    (FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile).then_some(fd)
}

/// A single bounded read: oversize attributes fail with `ERANGE`, and any
/// other size is rejected.
#[cfg(target_os = "linux")]
fn read_attribute(fd: &OwnedFd) -> Result<Option<[u8; PAYLOAD_BYTES]>, ()> {
    use rustix::io::Errno;
    let mut payload = [0u8; PAYLOAD_BYTES];
    match fgetxattr(fd, ATTR, &mut payload) {
        Ok(len) => Ok((len == PAYLOAD_BYTES).then_some(payload)),
        Err(Errno::NODATA | Errno::RANGE) => Ok(None),
        Err(_) => Err(()),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use rustix::io::Errno;
    use xudao_common::subscription::{ProviderDownload, SubscriptionInfo};

    use super::{ATTR, SubscriptionCache, open_cache};
    use crate::{HealthCheckConfig, ProviderSource::Proxy, ProxyProvider, ProxyProviderKind};

    fn provider(url: &str) -> ProxyProvider {
        ProxyProvider {
            kind: ProxyProviderKind::Http,
            url: Some(url.to_owned()),
            path: PathBuf::new(),
            interval_secs: None,
            headers: BTreeMap::from([("Authorization".into(), vec!["Bearer secret".into()])]),
            filter: None,
            exclude_filter: None,
            additional_prefix: None,
            additional_suffix: None,
            health_check: HealthCheckConfig::default(),
            proxy: None,
            nodes: Vec::new(),
        }
    }

    fn supports_xattrs(path: &Path) -> bool {
        let fd = open_cache(path).expect("open cache file");
        match rustix::fs::fsetxattr(&fd, ATTR, b"probe", rustix::fs::XattrFlags::empty()) {
            Ok(()) => {
                let _ = rustix::fs::fremovexattr(&fd, ATTR);
                true
            }
            Err(Errno::NOTSUP | Errno::NOSYS | Errno::ROFS | Errno::PERM) => false,
            Err(error) => panic!("unexpected xattr probe error: {error:?}"),
        }
    }

    #[test]
    fn shared_subscription_reuses_only_the_matching_http_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.yaml");
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  east: {type: http, proxy: DIRECT, path: sub.yaml, url: 'http://127.0.0.1/sub', filter: east}
  west: {type: http, proxy: DIRECT, path: sub.yaml, url: 'http://127.0.0.1/sub', filter: west}
  headers: {type: http, proxy: DIRECT, path: sub.yaml, url: 'http://127.0.0.1/sub', header: {X-Plan: other}, filter: unused}
  other: {type: http, proxy: DIRECT, path: sub.yaml, url: 'http://127.0.0.1/other', filter: unused}
  local: {type: file, path: sub.yaml, filter: unused}
rule-providers:
  domains: {type: file, path: sub.yaml, behavior: domain}
rules: ['RULE-SET,domains,REJECT', 'MATCH,DIRECT']
"#,
        )
        .unwrap();
        let info = SubscriptionInfo {
            total: 42,
            ..Default::default()
        };
        let fetched = std::cell::Cell::new(false);
        let fetch = |_, _, _| {
            assert!(!fetched.replace(true));
            Ok(ProviderDownload {
                body: b"proxies: [{name: east, type: direct}, {name: west, type: direct}]\npayload: [example.org]\n".to_vec(),
                subscription_info: Some(info),
            })
        };
        for expected in [Some(info), supports_xattrs(&path).then_some(info)] {
            let config =
                crate::prepare_daemon_config_response(&path, dir.path(), Some(&fetch), &|_, _| {
                    panic!("unexpected geo fetch")
                })
                .unwrap()
                .publish()
                .unwrap()
                .config;
            for name in ["east", "west"] {
                assert_eq!(config.subscription_info(name), expected, "{name}");
                let error = config
                    .prepare_provider_update(&config.rules, Proxy, name, Some(vec![]))
                    .err()
                    .expect("shared path cannot be updated individually");
                assert_eq!(error.code(), "provider-path-shared");
            }
            for name in ["headers", "other", "local", "domains"] {
                assert_eq!(config.subscription_info(name), None, "{name}");
            }
        }
    }

    #[test]
    fn plain_reload_rechecks_subscription_after_same_body_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.yaml");
        let body = b"proxies: [{name: node, type: direct}]\n";
        std::fs::write(dir.path().join("sub.yaml"), body).unwrap();
        std::fs::write(
            &path,
            r#"
mixed-port: 7890
proxy-providers:
  feed: {type: http, proxy: DIRECT, path: sub.yaml, url: 'http://127.0.0.1/sub'}
rules: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        let load = || crate::load_from_path(&path).unwrap().config;
        let active = load();
        let supported = supports_xattrs(&path);
        for total in [Some(10), Some(20), None] {
            let stale = load();
            let subscription_info = total.map(|total| SubscriptionInfo {
                total,
                ..Default::default()
            });
            let response = ProviderDownload {
                body: body.to_vec(),
                subscription_info,
            };
            let update = active
                .prepare_provider_download(&active.rules, Proxy, "feed", Some(response))
                .unwrap();
            assert!(update.config.is_none());
            update.publish(|| {}).unwrap();
            assert_eq!(active.subscription_info("feed"), subscription_info);
            let _publication =
                crate::ProviderCachePublication::for_loaded(stale.provider_source.as_deref())
                    .unwrap();
            if supported {
                assert_eq!(stale.subscription_info("feed"), subscription_info);
            }
        }
    }

    #[test]
    fn roundtrip_and_invalidation() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("cache.yaml");
        std::fs::write(&path, b"provider body").expect("write cache file");
        if !supports_xattrs(&path) {
            return;
        }

        let cache = SubscriptionCache::new(&provider("https://example.invalid/sub"), &[7; 32]);
        let info = SubscriptionInfo {
            upload: 1,
            download: 2,
            total: 3,
            expire: 4,
        };
        cache.write(&path, Some(info));
        assert_eq!(cache.read(&path), Ok(Some(info)));

        let other_source =
            SubscriptionCache::new(&provider("https://example.invalid/other"), &[7; 32]);
        assert_eq!(other_source.read(&path), Ok(None));

        let other_body = SubscriptionCache::new(&provider("https://example.invalid/sub"), &[8; 32]);
        assert_eq!(other_body.read(&path), Ok(None));

        cache.write(&path, None);
        assert_eq!(cache.read(&path), Ok(None));
    }
}
