//! Configuration loading for an unrooted Android VPN engine.

use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags, open, openat};
use rustix::process::geteuid;
use xudao_config::{
    Config, ConfigError, DIRECT, EbpfConfig, LoadedConfig, Mode as RoutingMode, Outbound,
    PrivateFileOpener, REJECT, load_private_config,
};
use xudao_netstack::{MAX_TCP_FLOWS, TcpConfigError, TcpLimits};

const PATH_LIMIT: usize = libc::PATH_MAX as usize;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AndroidConfigError {
    #[error("Invalid absolute configuration path or VPN MTU")]
    InvalidArgument,
    #[error("Could not read or validate the app-private configuration")]
    Config,
    #[error("Configuration requests a feature unavailable to the Android VPN")]
    Unsupported,
}

impl AndroidConfigError {
    /// Stable JNI status from ADR 0011 §4.3.
    pub const fn code(&self) -> i32 {
        match self {
            Self::InvalidArgument => 1,
            Self::Config => 2,
            Self::Unsupported => 10,
        }
    }
}

/// Load and normalize one snapshot before creating an engine or duplicating the
/// TUN fd. Supply the app's trusted storage directory independently of `path`.
/// Use the same entry point on reload with the active VpnService MTU.
pub fn load(private_dir: &Path, path: &Path, mtu: i32) -> Result<LoadedConfig, AndroidConfigError> {
    ProfileLoader::open(private_dir, path, mtu).map(|(_, loaded)| loaded)
}

pub(crate) struct ProfileLoader {
    files: Arc<PrivateFileOpener>,
    mtu: u16,
}

impl ProfileLoader {
    pub(crate) fn open(
        private_dir: &Path,
        path: &Path,
        mtu: i32,
    ) -> Result<(Self, LoadedConfig), AndroidConfigError> {
        let mtu = u16::try_from(mtu)
            .ok()
            .filter(|&mtu| mtu >= 576)
            .ok_or(AndroidConfigError::InvalidArgument)?;
        if !valid_argument(private_dir) || !valid_argument(path) {
            return Err(AndroidConfigError::InvalidArgument);
        }
        let directory =
            PrivateDirectory::open(private_dir).map_err(|_| AndroidConfigError::Config)?;
        let loader = Self {
            files: Arc::new(move |path| directory.file(path)),
            mtu,
        };
        let loaded = loader.load(path)?;
        Ok((loader, loaded))
    }

    pub(crate) fn load(&self, path: &Path) -> Result<LoadedConfig, AndroidConfigError> {
        if !valid_argument(path) {
            return Err(AndroidConfigError::InvalidArgument);
        }
        load_private_config(path, Arc::clone(&self.files), |config, warnings| {
            normalize(config, warnings, self.mtu)
        })
        .map_err(|error| match error {
            ConfigError::Unsupported(_) => AndroidConfigError::Unsupported,
            _ => AndroidConfigError::Config,
        })
    }
}

// Only an implicit GLOBAL made from proxy nodes is safe to offer (ADR 0073).
pub(crate) fn pure_proxy_list(config: &Config) -> bool {
    if config.mode != RoutingMode::Rule || !config.rules.is_empty() || !config.groups.is_empty() {
        return false;
    }
    let mut usable = false;
    for (name, outbound) in &config.outbounds {
        if name.eq_ignore_ascii_case("GLOBAL") {
            return false;
        }
        match outbound {
            Outbound::Direct if name == DIRECT => (),
            Outbound::Reject if name == REJECT => (),
            Outbound::Direct | Outbound::Reject => return false,
            _ => usable = true,
        }
    }
    usable
}

pub(crate) fn tcp_limits(
    config: &Config,
    mut defaults: TcpLimits,
) -> Result<TcpLimits, TcpConfigError> {
    if let Some(max_flows) = config.max_tcp_connections {
        defaults.max_flows = max_flows;
    }
    defaults.validate()?;
    Ok(defaults)
}

fn valid_argument(path: &Path) -> bool {
    path.is_absolute()
        && path
            .to_str()
            .is_some_and(|s| s.len() < PATH_LIMIT && !s.contains('\0'))
}

fn normalize(config: &mut Config, warnings: &mut Vec<String>, mtu: u16) -> Result<(), ConfigError> {
    if config.max_tcp_connections.is_some() {
        tcp_limits(config, TcpLimits::default()).map_err(|_| {
            ConfigError::Invalid(format!(
                "general.max_tcp_connections must be in 1..={MAX_TCP_FLOWS} on Android VPN [max-tcp-connections]"
            ))
        })?;
    }
    if config.routing_mark.is_some() {
        return Err(ConfigError::Unsupported(
            "Android VPN does not support routing marks".into(),
        ));
    }
    if config.ebpf.enable
        || config.ebpf.local_tcp
        || config.ebpf.tcp_socket
        || config.ebpf.udp_socket
        || config.ebpf.require
    {
        return Err(ConfigError::Unsupported(
            "eBPF requires a rooted Android datapath".into(),
        ));
    }
    config.ebpf = EbpfConfig::default();
    let tun = config.tun.get_or_insert_default();
    if !tun.route_exclude_address.is_empty() {
        return Err(ConfigError::Unsupported(
            "Android VPN does not support route exclusions".into(),
        ));
    }
    if tun.mtu.is_some_and(|configured| configured != mtu) {
        return Err(ConfigError::Invalid(
            "tun.mtu differs from the VPN MTU".into(),
        ));
    }
    tun.mtu = Some(mtu);
    if tun.enable
        || tun.device.is_some()
        || tun.stack.is_some()
        || tun.auto_route.is_some()
        || tun.auto_redirect.is_some()
        || tun.auto_detect_interface.is_some()
        || tun.strict_route.is_some()
    {
        warnings.push("Android VpnService owns the TUN device, stack and routing".into());
    }
    tun.enable = false;
    if !tun.dns_hijack.is_empty() {
        warnings.push(
            "Android handles port 53 according to dns.enable and ignores tun.dns-hijack".into(),
        );
    }
    if !config.inbounds.is_empty() {
        config.inbounds.clear();
        warnings.push("Android ignores configured inbound listeners".into());
    }
    if config.api.take().is_some() || config.external_controller_cors.is_some() {
        config.external_controller_cors = None;
        warnings.push("Android disables the control API".into());
    }
    if config.interface_name.take().is_some() {
        warnings.push("Android VpnService selects the network interface".into());
    }
    config.allow_lan = false;
    config.bind_address = None;
    config.dns.listen = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    Ok(())
}

struct PrivateDirectory {
    path: PathBuf,
    directory: File,
}

impl PrivateDirectory {
    fn open(path: &Path) -> io::Result<Self> {
        let mut directory = File::from(open("/", directory_flags(), Mode::empty())?);
        let relative = path.strip_prefix("/").map_err(|_| denied())?;
        if relative.as_os_str().is_empty() {
            return Err(denied());
        }
        // System ancestors may be search-only and owned by Android. Pin each
        // component without following aliases on the way to the trusted root.
        for component in relative.components() {
            directory = File::from(openat(
                &directory,
                name(component)?,
                directory_flags(),
                Mode::empty(),
            )?);
        }
        check_directory(&directory)?;
        Ok(Self {
            path: path.into(),
            directory,
        })
    }

    fn file(&self, path: &Path) -> io::Result<File> {
        if path.as_os_str().len() >= PATH_LIMIT {
            return Err(denied());
        }
        check_directory(&self.directory)?;
        let relative = path.strip_prefix(&self.path).map_err(|_| denied())?;
        let mut parts = relative.components();
        let leaf = name(parts.next_back().ok_or_else(denied)?)?;
        let mut parent = None;
        for component in parts {
            let directory = File::from(openat(
                parent.as_ref().unwrap_or(&self.directory),
                name(component)?,
                directory_flags(),
                Mode::empty(),
            )?);
            check_directory(&directory)?;
            parent = Some(directory);
        }
        // NONBLOCK prevents a substituted FIFO from stalling open before fstat.
        let flags =
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        let file = File::from(openat(
            parent.as_ref().unwrap_or(&self.directory),
            leaf,
            flags,
            Mode::empty(),
        )?);
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(denied());
        }
        Ok(file)
    }
}

fn name(component: Component<'_>) -> io::Result<&std::ffi::OsStr> {
    match component {
        Component::Normal(name) => Ok(name),
        _ => Err(denied()),
    }
}

fn directory_flags() -> OFlags {
    OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn check_directory(directory: &File) -> io::Result<()> {
    let metadata = directory.metadata()?;
    let uid = geteuid().as_raw();
    // Android may create an internal storage directory with group write for the
    // app's own per-UID group. A shared group must never control path components.
    let app_group = cfg!(target_os = "android") && metadata.gid() == uid;
    if metadata.uid() != uid
        || metadata.mode() & 0o002 != 0
        || (metadata.mode() & 0o020 != 0 && !app_group)
    {
        return Err(denied());
    }
    Ok(())
}

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_alone_is_a_usable_proxy_for_an_implicit_global() {
        use std::io::Write;

        let root = tempfile::tempdir().unwrap();
        let mut profile = tempfile::NamedTempFile::with_suffix_in(".yaml", root.path()).unwrap();
        profile
            .write_all(
                b"proxies:
  - name: relay
    type: tuic
    server: 127.0.0.1
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    password: fixture
",
            )
            .unwrap();
        let mut config = load(root.path(), profile.path(), 1500).unwrap().config;
        assert!(pure_proxy_list(&config));
        config.outbounds.insert("bypass".into(), Outbound::Direct);
        assert!(!pure_proxy_list(&config));
    }

    #[test]
    fn profile_tcp_limit_overrides_the_forwarder_default() {
        let config = Config {
            max_tcp_connections: Some(32),
            ..Config::default()
        };
        let defaults = TcpLimits {
            max_flows: 64,
            ..TcpLimits::default()
        };
        let limits = tcp_limits(&config, defaults).expect("valid Android TCP limits");
        assert_eq!(limits.max_flows, 32);
        assert_eq!(limits.new_flows_per_second, defaults.new_flows_per_second);
    }

    #[test]
    fn absent_profile_tcp_limit_keeps_the_forwarder_value() {
        let config = Config::default();
        let defaults = TcpLimits {
            max_flows: 64,
            ..TcpLimits::default()
        };
        assert_eq!(tcp_limits(&config, defaults).unwrap().max_flows, 64);
    }

    #[test]
    fn profile_tcp_limit_uses_the_netstack_boundary() {
        let accepted = Config {
            max_tcp_connections: Some(MAX_TCP_FLOWS),
            ..Config::default()
        };
        assert_eq!(
            tcp_limits(&accepted, TcpLimits::default())
                .expect("the Android TCP flow boundary is inclusive")
                .max_flows,
            MAX_TCP_FLOWS
        );

        let rejected = Config {
            max_tcp_connections: Some(MAX_TCP_FLOWS + 1),
            ..Config::default()
        };
        assert!(matches!(
            tcp_limits(&rejected, TcpLimits::default()),
            Err(TcpConfigError::Limits)
        ));
    }
}
