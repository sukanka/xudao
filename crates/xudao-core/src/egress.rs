//! Namespace-local Linux TUN egress policy for new outbound sockets.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use ipnet::IpNet;
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use xudao_datapath::route_events::RouteEvents;

const MAX_ROUTE_DUMP_BYTES: u64 = 2 * 1024 * 1024;
const DUMP_TIMEOUT: Duration = Duration::from_secs(3);
const UPDATE_DELAY: Duration = Duration::from_secs(1);
const RESYNC_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) struct Egress {
    tun: String,
    active: ArcSwapOption<ArcSwap<Routes>>,
}

impl Egress {
    pub(crate) fn new(tun: &str) -> Self {
        Self {
            tun: tun.to_owned(),
            active: ArcSwapOption::empty(),
        }
    }

    pub(crate) fn device_for(
        &self,
        remote: SocketAddr,
        pin: Option<&Arc<str>>,
    ) -> io::Result<Option<Arc<str>>> {
        let address = remote.ip().to_canonical();
        if is_local_scope(address) {
            return Ok(None);
        }
        let active = self.active.load();
        let Some(active) = active.as_ref() else {
            return Ok(None);
        };
        if let Some(device) = pin {
            if device.is_empty() || device.len() >= libc::IFNAMSIZ || device.as_bytes().contains(&0)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "E_TUN_EGRESS: invalid outbound interface name",
                ));
            }
            if device.as_ref() == self.tun {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "E_TUN_EGRESS: outbound interface is the capture TUN",
                ));
            }
            return Ok(Some(Arc::clone(device)));
        }
        active.load().device_for(address)
    }

    pub(crate) async fn start(self: &Arc<Self>) -> io::Result<EgressMonitor> {
        // Subscribe before the first dump so a concurrent route update triggers a refresh.
        let events = RouteEvents::subscribe()?;
        let routes = read_routes(&self.tun).await?;
        routes.log_defaults();
        let active = Arc::new(ArcSwap::from_pointee(routes));
        self.active.store(Some(Arc::clone(&active)));
        let task = tokio::spawn(monitor(events, self.tun.clone(), active));
        Ok(EgressMonitor {
            egress: Arc::clone(self),
            task,
        })
    }
}

pub(crate) struct EgressMonitor {
    egress: Arc<Egress>,
    task: JoinHandle<()>,
}

impl Drop for EgressMonitor {
    fn drop(&mut self) {
        self.egress.active.store(None);
        self.task.abort();
    }
}

async fn monitor(events: RouteEvents, tun: String, active: Arc<ArcSwap<Routes>>) {
    loop {
        match timeout(RESYNC_INTERVAL, events.changed()).await {
            Ok(Ok(())) => sleep(UPDATE_DELAY).await,
            Ok(Err(error)) => {
                tracing::warn!(%error, "E_TUN_EGRESS: route notifications failed");
                sleep(RESYNC_INTERVAL).await;
            }
            Err(_) => (),
        }
        match read_routes(&tun).await {
            Ok(routes) => {
                let routes = Arc::new(routes);
                let previous = active.swap(Arc::clone(&routes));
                if previous.v4 != routes.v4 || previous.v6 != routes.v6 {
                    routes.log_defaults();
                }
            }
            Err(error) => {
                tracing::warn!(%error, "E_TUN_EGRESS: could not refresh routes");
                active.store(Arc::new(Routes::default()));
            }
        }
    }
}

#[derive(Default)]
struct Routes {
    v4: Option<Arc<str>>,
    v6: Option<Arc<str>>,
    specific: Vec<IpNet>,
    capture: Vec<IpNet>,
}

impl Routes {
    fn from_dumps(v4: Vec<Route>, v6: Vec<Route>, tun: &str) -> Self {
        let v4_device = default_devices(&v4, tun).next();
        let mut v6_defaults = default_devices(&v6, tun);
        let first_v6 = v6_defaults.next();
        // Follow the monitored IPv4 uplink for IPv6 if it also has an IPv6 default.
        let v6_device = v4_device
            .filter(|device| {
                first_v6 == Some(*device) || v6_defaults.any(|candidate| candidate == *device)
            })
            .or(first_v6);
        let mut specific = Vec::new();
        let mut capture = Vec::new();
        for (route, prefix) in v4
            .iter()
            .chain(&v6)
            .filter_map(|route| route.specific().map(|prefix| (route, prefix)))
        {
            if route.dev.as_deref() == Some(tun) {
                capture.push(prefix);
            } else {
                specific.push(prefix);
            }
        }
        Self {
            v4: v4_device.map(Arc::from),
            v6: v6_device.map(Arc::from),
            specific: compact_prefixes(&specific),
            capture: compact_prefixes(&capture),
        }
    }

    fn device_for(&self, address: IpAddr) -> io::Result<Option<Arc<str>>> {
        if matches_prefix(&self.capture, address) {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "E_TUN_EGRESS: destination has a route to the capture TUN",
            ));
        }
        // If an explicit destination route exists, leave its policy lookup to Linux.
        if matches_prefix(&self.specific, address) {
            return Ok(None);
        }
        let device = if address.is_ipv4() {
            &self.v4
        } else {
            &self.v6
        };
        device.clone().map(Some).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "E_TUN_EGRESS: no usable default uplink for the destination address family",
            )
        })
    }

    fn log_defaults(&self) {
        tracing::debug!(
            ipv4 = self.v4.as_deref().unwrap_or("none"),
            ipv6 = self.v6.as_deref().unwrap_or("none"),
            "Linux TUN egress updated"
        );
    }
}

fn compact_prefixes(prefixes: &Vec<IpNet>) -> Vec<IpNet> {
    let mut prefixes = IpNet::aggregate(prefixes);
    prefixes.sort_unstable_by_key(IpNet::network);
    prefixes
}

fn matches_prefix(prefixes: &[IpNet], address: IpAddr) -> bool {
    let end = prefixes.partition_point(|network| network.network() <= address);
    end > 0 && prefixes[end - 1].contains(&address)
}

#[derive(Deserialize)]
struct Route {
    dst: String,
    table: Option<serde_json::Value>,
    dev: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    metric: u32,
}

impl Route {
    fn is_main(&self) -> bool {
        matches!(
            self.table.as_ref().and_then(serde_json::Value::as_str),
            Some("main" | "254")
        ) || self
            .table
            .as_ref()
            .is_none_or(|table| table.as_u64() == Some(254))
    }

    fn specific(&self) -> Option<IpNet> {
        if self.is_default() {
            return None;
        }
        self.dst
            .parse()
            .ok()
            .or_else(|| self.dst.parse::<IpAddr>().ok().map(IpNet::from))
    }

    fn is_default(&self) -> bool {
        matches!(self.dst.as_str(), "default" | "0.0.0.0/0" | "::/0")
    }
}

fn default_devices<'a>(routes: &'a [Route], tun: &'a str) -> impl Iterator<Item = &'a str> {
    let mut defaults = routes
        .iter()
        .filter_map(move |route| {
            let device = route.dev.as_deref()?;
            (device != tun
                && route.is_default()
                && route.is_main()
                && route.kind.as_deref().is_none_or(|kind| kind == "unicast")
                && !route.flags.iter().any(|flag| flag == "linkdown"))
            .then_some((route.metric, device))
        })
        .collect::<Vec<_>>();
    defaults.sort_by_key(|(metric, _)| *metric);
    defaults.into_iter().map(|(_, device)| device)
}

fn is_local_scope(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
        }
    }
}

async fn read_routes(tun: &str) -> io::Result<Routes> {
    let (v4, v6) = tokio::try_join!(route_dump("-4"), route_dump("-6"))?;
    Ok(Routes::from_dumps(v4, v6, tun))
}

async fn route_dump(family: &str) -> io::Result<Vec<Route>> {
    timeout(DUMP_TIMEOUT, async {
        let mut child = Command::new("ip")
            .args(["-j", family, "route", "show", "table", "all"])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing ip route output"))?;
        let mut data = Vec::new();
        stdout
            .take(MAX_ROUTE_DUMP_BYTES + 1)
            .read_to_end(&mut data)
            .await?;
        if data.len() as u64 > MAX_ROUTE_DUMP_BYTES {
            return Err(io::Error::other("ip route dump exceeds size limit"));
        }
        let status = child.wait().await?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "ip {family} route dump failed with {status}"
            )));
        }
        serde_json::from_slice(&data).map_err(Into::into)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(routes: &str) -> Vec<Route> {
        serde_json::from_str(routes).expect("ip route fixture")
    }

    #[test]
    fn selects_a_shared_uplink_and_leaves_specific_routes_to_linux() -> io::Result<()> {
        let routes = Routes::from_dumps(
            parse(
                r#"[
                {"dst":"default","table":"2024","dev":"xudao0"},
                {"dst":"default","dev":"xudao0","metric":1},
                {"dst":"default","dev":"down","flags":["linkdown"],"metric":2},
                {"dst":"default","table":"main","dev":"alternate","metric":200},
                {"dst":"default","table":254,"dev":"uplink","metric":100},
                {"dst":"192.0.2.0/24","dev":"lan"},
                {"dst":"192.0.2.77","table":"local","dev":"lan"},
                {"dst":"203.0.113.19","table":"2025","dev":"alternate"}
            ]"#,
            ),
            parse(
                r#"[
                {"dst":"default","dev":"alternate","metric":100},
                {"dst":"default","dev":"uplink","metric":200},
                {"dst":"2001:db8:1::/64","dev":"lan"}
            ]"#,
            ),
            "xudao0",
        );
        for address in ["198.51.100.1", "2001:db8:2::1"] {
            assert_eq!(
                routes.device_for(address.parse().expect("IP"))?.as_deref(),
                Some("uplink")
            );
        }
        for address in ["192.0.2.22", "192.0.2.77", "203.0.113.19", "2001:db8:1::1"] {
            assert_eq!(routes.device_for(address.parse().expect("IP"))?, None);
        }
        Ok(())
    }

    #[test]
    fn selects_a_family_fallback_and_rejects_a_tun_default() -> io::Result<()> {
        let routes = Routes::from_dumps(
            parse(r#"[{"dst":"default","dev":"xudao0"},{"dst":"203.0.113.0/24","dev":"xudao0"}]"#),
            parse(r#"[{"dst":"default","dev":"uplink"}]"#),
            "xudao0",
        );
        assert_eq!(
            routes
                .device_for("2001:db8::1".parse().expect("IP"))?
                .as_deref(),
            Some("uplink")
        );
        assert_eq!(
            routes
                .device_for("192.0.2.1".parse().expect("IP"))
                .expect_err("TUN must not be an uplink")
                .kind(),
            io::ErrorKind::NetworkUnreachable
        );
        let captured = routes
            .device_for("203.0.113.1".parse().expect("IP"))
            .expect_err("specific capture route must fail closed");
        assert!(captured.to_string().contains("route to the capture TUN"));
        Ok(())
    }

    #[test]
    fn explicit_pin_precedes_detection_and_local_scope_bypasses_binding() -> io::Result<()> {
        let policy = Egress::new("xudao0");
        let pin = Arc::from("wan1");
        let remote = "192.0.2.1:53".parse().expect("address");
        assert!(policy.device_for(remote, Some(&pin))?.is_none());
        policy
            .active
            .store(Some(Arc::new(ArcSwap::from_pointee(Routes::default()))));
        assert_eq!(
            policy
                .device_for("192.0.2.1:53".parse().expect("address"), Some(&pin))?
                .as_deref(),
            Some("wan1")
        );
        for remote in [
            "127.0.0.1:53",
            "[::1]:53",
            "[::ffff:127.0.0.1]:53",
            "[fe80::1%3]:53",
        ] {
            assert!(
                policy
                    .device_for(remote.parse().expect("address"), Some(&pin))?
                    .is_none()
            );
        }
        assert!(
            policy
                .device_for(
                    "192.0.2.1:53".parse().expect("address"),
                    Some(&Arc::from("xudao0\0lan"))
                )
                .is_err()
        );
        let own_tun = Arc::from("xudao0");
        assert!(
            policy
                .device_for("192.0.2.1:53".parse().expect("address"), Some(&own_tun))
                .is_err()
        );
        Ok(())
    }
}
