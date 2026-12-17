use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;
use xudao_proxy::InboundType;

/// Maximum number of simultaneously tracked connections.
pub const MAX_TRACKED_CONNECTIONS: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectionNetwork {
    #[default]
    Tcp,
    Udp,
}

impl ConnectionNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Where the routing name attached to a Linux flow came from.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainSource {
    /// No routing name is known for this flow.
    #[default]
    Unknown,
    /// An explicit domain target supplied a name.
    ExplicitProxy,
    /// A fake-IP mapping resolved to a name.
    FakeIp,
    /// An accepted HTTP `Host` sniff supplied a name.
    HttpHost,
    /// An accepted TLS SNI sniff supplied a name.
    TlsSni,
    /// An accepted QUIC SNI sniff supplied a name.
    QuicSni,
    /// An accepted DNS question supplied a name.
    DnsQuestion,
    /// A name recorded from the real-IP-to-domain DNS association map.
    DnsAssociation,
}

#[cfg(target_os = "linux")]
impl DomainSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::ExplicitProxy => "explicit-proxy",
            Self::FakeIp => "fake-ip",
            Self::HttpHost => "http-host",
            Self::TlsSni => "tls-sni",
            Self::QuicSni => "quic-sni",
            Self::DnsQuestion => "dns-question",
            Self::DnsAssociation => "dns-association",
        }
    }
}

/// Resolution state of the routing name attached to a Linux flow.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainStatus {
    /// A routing name was resolved without disagreement.
    Known,
    /// No routing name is known for this flow.
    #[default]
    Unknown,
    /// Candidate names disagreed or the candidate set overflowed.
    Ambiguous,
    /// Every candidate agreed on the same first-match named policy.
    Consensus,
    /// A sniffed name conflicts with the recorded DNS history.
    Conflict,
}

#[cfg(target_os = "linux")]
impl DomainStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Unknown => "unknown",
            Self::Ambiguous => "ambiguous",
            Self::Consensus => "consensus",
            Self::Conflict => "conflict",
        }
    }
}

/// Routing-name provenance and resolution state stored with a connection.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DomainMetadata {
    pub source: DomainSource,
    pub status: DomainStatus,
}

#[cfg(target_os = "linux")]
type DomainArg = DomainMetadata;
#[cfg(not(target_os = "linux"))]
type DomainArg = ();

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub source: SocketAddr,
    pub inbound: String,
    pub inbound_port: u16,
    pub destination: String,
    pub host: Option<String>,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
    pub outbound: String,
    pub rule: Option<String>,
    /// Best-effort UID of the socket that created the connection.
    pub uid: Option<u32>,
    /// Best-effort basename of the verified executable on Linux.
    pub process_name: Option<String>,
    /// Best-effort executable path from `/proc/<pid>/exe`.
    pub process_path: Option<String>,
}

#[derive(Debug)]
pub struct ConnectionRecord {
    pub id: u64,
    pub source: SocketAddr,
    pub inbound: String,
    pub inbound_port: u16,
    pub destination: String,
    pub host: Option<String>,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
    pub outbound: String,
    pub rule: Option<String>,
    /// Best-effort UID of the socket that created the connection.
    pub uid: Option<u32>,
    /// Best-effort basename of the verified executable on Linux.
    pub process_name: Option<String>,
    /// Best-effort executable path from `/proc/<pid>/exe`.
    pub process_path: Option<String>,
    pub network: ConnectionNetwork,
    /// Flow ingress as observed by the caller that accepted it.
    pub inbound_type: InboundType,
    /// Routing-name provenance and resolution state for Linux flows.
    #[cfg(target_os = "linux")]
    pub domain: DomainMetadata,
    pub started: SystemTime,
    /// Canonical names in selection order, outermost first.
    groups: Vec<String>,
    upload: AtomicU64,
    download: AtomicU64,
    closed: AtomicBool,
    close_notify: Notify,
}

impl ConnectionRecord {
    // Mark under the registry lock so retargeting cannot miss a close.
    // Wake the handler after releasing the lock.
    fn mark_closed(self: &Arc<Self>) -> Arc<Self> {
        self.closed.store(true, Ordering::Release);
        Arc::clone(self)
    }
    /// The selected route in mihomo wire order, from leaf to outermost group.
    pub fn chains(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.outbound.as_str()).chain(self.groups.iter().rev().map(String::as_str))
    }

    pub fn upload(&self) -> u64 {
        self.upload.load(Ordering::Relaxed)
    }

    pub fn download(&self) -> u64 {
        self.download.load(Ordering::Relaxed)
    }
}

pub struct TrackerSnapshot {
    pub connections: Vec<Arc<ConnectionRecord>>,
    pub upload_total: u64,
    pub download_total: u64,
}

/// Engine-lifetime UDP/443 relay quality counters.
#[derive(Debug, Default)]
pub(crate) struct UdpQuality {
    pub(crate) first_replies: AtomicU64,
    pub(crate) setup_failures: AtomicU64,
    pub(crate) unanswered_initials: AtomicU64,
    pub(crate) quic_stalls: AtomicU64,
    pub(crate) relay_failures: AtomicU64,
}

/// A consistent-at-sample-time view of the UDP/443 quality counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpQualitySnapshot {
    pub first_replies: u64,
    pub setup_failures: u64,
    pub unanswered_initials: u64,
    pub quic_stalls: u64,
    pub relay_failures: u64,
}

struct Inner {
    next_id: u64,
    active: BTreeMap<u64, Arc<ConnectionRecord>>,
    // Removing a flow and crediting both totals must be one operation for readers.
    finished_upload: u64,
    finished_download: u64,
}

pub struct Tracker {
    inner: Mutex<Inner>,
    max_connections: usize,
    close_all: Notify,
    pub(crate) udp_quality: UdpQuality,
}

impl Tracker {
    pub fn new(max_connections: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                next_id: 1,
                active: BTreeMap::new(),
                finished_upload: 0,
                finished_download: 0,
            }),
            max_connections: max_connections.max(1),
            close_all: Notify::new(),
            udp_quality: UdpQuality::default(),
        }
    }

    /// Register a new TCP connection.
    ///
    /// Returns `None` when the tracking limit is reached; the connection itself
    /// should continue without tracking.
    pub fn track(self: &Arc<Self>, info: ConnectionInfo) -> Option<TrackedConnection> {
        self.track_with_network(info, ConnectionNetwork::Tcp)
    }

    /// Register a new connection with an explicit network type.
    ///
    /// Returns `None` when the tracking limit is reached; the connection itself
    /// should continue without tracking.
    pub fn track_with_network(
        self: &Arc<Self>,
        info: ConnectionInfo,
        network: ConnectionNetwork,
    ) -> Option<TrackedConnection> {
        self.track_with_inbound_type(info, network, InboundType::Unknown, Vec::new())
    }

    pub(crate) fn track_with_inbound_type(
        self: &Arc<Self>,
        info: ConnectionInfo,
        network: ConnectionNetwork,
        inbound_type: InboundType,
        groups: Vec<String>,
    ) -> Option<TrackedConnection> {
        #[cfg(target_os = "linux")]
        {
            self.track_with_domain(
                info,
                network,
                inbound_type,
                groups,
                DomainMetadata::default(),
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.track_record(info, network, inbound_type, groups, ())
        }
    }

    /// Register a new connection that carries domain provenance metadata.
    ///
    /// Returns `None` when the tracking limit is reached; the connection itself
    /// should continue without tracking.
    #[cfg(target_os = "linux")]
    pub(crate) fn track_with_domain(
        self: &Arc<Self>,
        info: ConnectionInfo,
        network: ConnectionNetwork,
        inbound_type: InboundType,
        groups: Vec<String>,
        domain: DomainMetadata,
    ) -> Option<TrackedConnection> {
        self.track_record(info, network, inbound_type, groups, domain)
    }

    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    fn track_record(
        self: &Arc<Self>,
        info: ConnectionInfo,
        network: ConnectionNetwork,
        inbound_type: InboundType,
        groups: Vec<String>,
        domain: DomainArg,
    ) -> Option<TrackedConnection> {
        let mut inner = lock(&self.inner);
        if inner.active.len() >= self.max_connections {
            return None;
        }
        let mut id = inner.next_id;
        while inner.active.contains_key(&id) {
            id = id.wrapping_add(1).max(1);
        }
        inner.next_id = id.wrapping_add(1).max(1);
        let record = Arc::new(ConnectionRecord {
            id,
            source: info.source,
            inbound: info.inbound,
            inbound_port: info.inbound_port,
            destination: info.destination,
            host: info.host,
            destination_ip: info.destination_ip,
            destination_port: info.destination_port,
            outbound: info.outbound,
            groups,
            rule: info.rule,
            uid: info.uid,
            process_name: info.process_name,
            process_path: info.process_path,
            network,
            inbound_type,
            #[cfg(target_os = "linux")]
            domain,
            started: SystemTime::now(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });
        inner.active.insert(id, Arc::clone(&record));
        Some(TrackedConnection {
            tracker: Arc::clone(self),
            record,
        })
    }

    pub fn snapshot(&self) -> TrackerSnapshot {
        let inner = lock(&self.inner);
        let connections: Vec<_> = inner.active.values().cloned().collect();
        let mut upload_total = inner.finished_upload;
        let mut download_total = inner.finished_download;
        for record in &connections {
            upload_total = upload_total.saturating_add(record.upload());
            download_total = download_total.saturating_add(record.download());
        }
        TrackerSnapshot {
            connections,
            upload_total,
            download_total,
        }
    }

    pub fn totals(&self) -> (u64, u64) {
        let inner = lock(&self.inner);
        let mut upload = inner.finished_upload;
        let mut download = inner.finished_download;
        for record in inner.active.values() {
            upload = upload.saturating_add(record.upload());
            download = download.saturating_add(record.download());
        }
        (upload, download)
    }

    /// Aggregate UDP/443 quality observations for the engine lifetime.
    pub fn udp_quality_snapshot(&self) -> UdpQualitySnapshot {
        UdpQualitySnapshot {
            first_replies: self.udp_quality.first_replies.load(Ordering::Relaxed),
            setup_failures: self.udp_quality.setup_failures.load(Ordering::Relaxed),
            unanswered_initials: self.udp_quality.unanswered_initials.load(Ordering::Relaxed),
            quic_stalls: self.udp_quality.quic_stalls.load(Ordering::Relaxed),
            relay_failures: self.udp_quality.relay_failures.load(Ordering::Relaxed),
        }
    }

    /// Request that a tracked connection stops relaying.
    ///
    /// Returns `false` when the connection is no longer tracked.
    pub fn close(&self, id: u64) -> bool {
        let record = lock(&self.inner)
            .active
            .get(&id)
            .map(ConnectionRecord::mark_closed);
        match record {
            Some(record) => {
                record.close_notify.notify_one();
                true
            }
            None => false,
        }
    }

    /// A full tracker has no per-connection ID to cancel during TCP setup.
    pub(crate) fn all_closed(&self) -> impl Future<Output = ()> + '_ {
        self.close_all.notified()
    }

    /// Request that all tracked connections stop relaying.
    pub fn close_all(&self) {
        let records: Vec<_> = lock(&self.inner)
            .active
            .values()
            .map(ConnectionRecord::mark_closed)
            .collect();
        self.close_all.notify_waiters();
        for record in records {
            record.close_notify.notify_one();
        }
    }
}

pub struct TrackedConnection {
    tracker: Arc<Tracker>,
    record: Arc<ConnectionRecord>,
}

impl TrackedConnection {
    pub fn record(&self) -> &Arc<ConnectionRecord> {
        &self.record
    }

    /// Replace only the leaf before relay starts. Existing API snapshots keep
    /// the first attempt and cannot acquire bytes from the replacement.
    pub(crate) fn retarget(&mut self, outbound: &str) {
        let old = &self.record;
        let next = Arc::new(ConnectionRecord {
            id: old.id,
            source: old.source,
            inbound: old.inbound.clone(),
            inbound_port: old.inbound_port,
            destination: old.destination.clone(),
            host: old.host.clone(),
            destination_ip: old.destination_ip,
            destination_port: old.destination_port,
            outbound: outbound.to_owned(),
            rule: old.rule.clone(),
            uid: old.uid,
            process_name: old.process_name.clone(),
            process_path: old.process_path.clone(),
            network: old.network,
            inbound_type: old.inbound_type,
            #[cfg(target_os = "linux")]
            domain: old.domain,
            started: old.started,
            groups: old.groups.clone(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });
        let mut inner = lock(&self.tracker.inner);
        if old.closed.load(Ordering::Acquire) {
            return;
        }
        inner.active.insert(old.id, Arc::clone(&next));
        self.record = next;
    }

    pub fn upload_counter(&self) -> &AtomicU64 {
        &self.record.upload
    }

    pub fn download_counter(&self) -> &AtomicU64 {
        &self.record.download
    }

    /// Resolves once a close has been requested through [`Tracker::close`].
    pub async fn closed(&self) {
        if self.record.closed.load(Ordering::Acquire) {
            return;
        }
        self.record.close_notify.notified().await;
    }
}

impl Drop for TrackedConnection {
    fn drop(&mut self) {
        let mut inner = lock(&self.tracker.inner);
        if let Some(record) = inner.active.remove(&self.record.id) {
            inner.finished_upload = inner.finished_upload.saturating_add(record.upload());
            inner.finished_download = inner.finished_download.saturating_add(record.download());
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Format a timestamp as an RFC 3339 UTC string without pulling in a date crate.
pub fn format_rfc3339(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let seconds = duration.as_secs();
    let days = (seconds / 86_400) as i64;
    let seconds_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(destination: &str) -> ConnectionInfo {
        ConnectionInfo {
            source: "127.0.0.1:12345".parse().expect("source"),
            inbound: "mixed".to_string(),
            inbound_port: 7890,
            destination: destination.to_string(),
            host: Some(destination.to_string()),
            destination_ip: None,
            destination_port: 443,
            outbound: "proxy".to_string(),
            rule: Some("DomainSuffix,example.com".to_string()),
            uid: None,
            process_name: None,
            process_path: None,
        }
    }

    #[test]
    fn tracks_and_finishes_connections() {
        let tracker = Arc::new(Tracker::new(2));
        let first = tracker.track(info("example.com")).expect("track");
        let second = tracker.track(info("example.org")).expect("track");
        assert!(tracker.track(info("example.net")).is_none());

        first.upload_counter().fetch_add(10, Ordering::Relaxed);
        first.download_counter().fetch_add(20, Ordering::Relaxed);
        assert_eq!(tracker.totals(), (10, 20));
        assert_eq!(tracker.snapshot().connections.len(), 2);

        drop(first);
        assert_eq!(tracker.snapshot().connections.len(), 1);
        assert_eq!(tracker.totals(), (10, 20));
        drop(second);
        assert_eq!(tracker.totals(), (10, 20));
        assert!(tracker.snapshot().connections.is_empty());
    }

    #[test]
    fn closing_flows_preserves_totals_for_concurrent_readers() {
        const FLOWS: usize = 1024;
        let tracker = Arc::new(Tracker::new(FLOWS));
        let flows: Vec<_> = (0..FLOWS)
            .map(|_| {
                let flow = tracker.track(info("example.org")).expect("track");
                flow.upload_counter().store(3, Ordering::Relaxed);
                flow.download_counter().store(7, Ordering::Relaxed);
                flow
            })
            .collect();
        let expected = (3 * FLOWS as u64, 7 * FLOWS as u64);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let closer = scope.spawn(|| {
                start.wait();
                drop(flows);
            });
            start.wait();
            loop {
                assert_eq!(tracker.totals(), expected);
                let snapshot = tracker.snapshot();
                assert_eq!((snapshot.upload_total, snapshot.download_total), expected);
                if closer.is_finished() {
                    break;
                }
                std::thread::yield_now();
            }
        });
        assert!(tracker.snapshot().connections.is_empty());
        assert_eq!(tracker.totals(), expected);
    }

    #[tokio::test]
    async fn closes_connections() {
        let tracker = Arc::new(Tracker::new(4));
        let first = tracker.track(info("example.com")).expect("track");
        let second = tracker.track(info("example.org")).expect("track");
        let first_id = first.record().id;

        assert!(tracker.close(first_id));
        assert!(!tracker.close(9999));
        tokio::time::timeout(Duration::from_secs(1), first.closed())
            .await
            .expect("close notification");
        tracker.close_all();
        tokio::time::timeout(Duration::from_secs(1), second.closed())
            .await
            .expect("close notification");
    }

    #[tokio::test]
    async fn retarget_keeps_the_slot_identity_and_metadata_but_only_the_backup_gets_bytes() {
        let tracker = Arc::new(Tracker::new(1));
        let mut connection = tracker
            .track_with_inbound_type(
                info("example.org"),
                ConnectionNetwork::Tcp,
                InboundType::Tun,
                vec!["GLOBAL".into(), "auto".into()],
            )
            .unwrap();
        let old = Arc::clone(connection.record());
        connection.retarget("backup");
        assert!(tracker.track(info("busy")).is_none());
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.connections.len(), 1);
        let current = &snapshot.connections[0];
        assert!(Arc::ptr_eq(current, connection.record()));
        assert_eq!((current.id, current.started), (old.id, old.started));
        assert_eq!(current.inbound_type, InboundType::Tun);
        assert_eq!(current.host, old.host);
        assert_eq!(current.rule, old.rule);
        assert_eq!(current.outbound, "backup");
        assert!(current.chains().eq(["backup", "auto", "GLOBAL"]));
        assert!(old.chains().eq(["proxy", "auto", "GLOBAL"]));
        connection.download_counter().store(17, Ordering::Relaxed);
        assert_eq!(old.download(), 0);
        assert!(tracker.close(old.id));
        tokio::time::timeout(Duration::from_secs(1), connection.closed())
            .await
            .unwrap();
        drop(connection);
        assert_eq!(tracker.totals(), (0, 17));
    }

    #[tokio::test]
    async fn retarget_cannot_lose_a_close_racing_with_publication() {
        for all in [false, true] {
            let tracker = Arc::new(Tracker::new(1));
            let mut connection = tracker.track(info("example.org")).unwrap();
            let id = connection.record().id;
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    if all {
                        tracker.close_all();
                    } else {
                        assert!(tracker.close(id));
                    }
                });
                connection.retarget("backup");
            });
            tokio::time::timeout(Duration::from_secs(1), connection.closed())
                .await
                .unwrap();
        }
    }

    #[test]
    fn tracks_network_type_without_breaking_tcp_default() {
        let tracker = Arc::new(Tracker::new(2));
        let tcp = tracker.track(info("example.com")).expect("track TCP");
        let udp = tracker
            .track_with_network(info("example.org"), ConnectionNetwork::Udp)
            .expect("track UDP");
        assert_eq!(tcp.record().network, ConnectionNetwork::Tcp);
        assert!(tcp.record().chains().eq(["proxy"]));
        assert_eq!(udp.record().network, ConnectionNetwork::Udp);
        assert!(udp.record().chains().eq(["proxy"]));
        assert_eq!(udp.record().network.as_str(), "udp");
    }

    #[test]
    fn udp_quality_snapshot_starts_at_zero_and_reads_relaxed_counters() {
        let tracker = Arc::new(Tracker::new(1));
        assert_eq!(
            tracker.udp_quality_snapshot(),
            UdpQualitySnapshot {
                first_replies: 0,
                setup_failures: 0,
                unanswered_initials: 0,
                quic_stalls: 0,
                relay_failures: 0,
            }
        );
        tracker
            .udp_quality
            .first_replies
            .fetch_add(2, Ordering::Relaxed);
        tracker
            .udp_quality
            .setup_failures
            .fetch_add(1, Ordering::Relaxed);
        tracker
            .udp_quality
            .unanswered_initials
            .fetch_add(3, Ordering::Relaxed);
        tracker
            .udp_quality
            .quic_stalls
            .fetch_add(4, Ordering::Relaxed);
        tracker
            .udp_quality
            .relay_failures
            .fetch_add(5, Ordering::Relaxed);
        assert_eq!(
            tracker.udp_quality_snapshot(),
            UdpQualitySnapshot {
                first_replies: 2,
                setup_failures: 1,
                unanswered_initials: 3,
                quic_stalls: 4,
                relay_failures: 5,
            }
        );
    }

    #[test]
    fn snapshot_lists_the_leaf_before_its_groups() {
        let tracker = Arc::new(Tracker::new(1));
        let _tracked = tracker
            .track_with_inbound_type(
                info("example.com"),
                ConnectionNetwork::Udp,
                InboundType::Unknown,
                vec!["GLOBAL".into(), "Outer".into(), "Inner".into()],
            )
            .expect("track");
        let snapshot = tracker.snapshot();
        let record = &snapshot.connections[0];
        assert_eq!(record.outbound, "proxy");
        assert_eq!(
            record.chains().collect::<Vec<_>>(),
            ["proxy", "Inner", "Outer", "GLOBAL"]
        );
    }

    #[test]
    fn copies_process_metadata() {
        let tracker = Arc::new(Tracker::new(1));
        let mut connection = info("example.com");
        connection.uid = Some(1000);
        connection.process_name = Some("curl".to_string());
        connection.process_path = Some("/usr/bin/curl".to_string());

        let tracked = tracker.track(connection).expect("track");
        let record = tracked.record();
        assert_eq!(record.uid, Some(1000));
        assert_eq!(record.process_name.as_deref(), Some("curl"));
        assert_eq!(record.process_path.as_deref(), Some("/usr/bin/curl"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tracks_domain_metadata() {
        let tracker = Arc::new(Tracker::new(2));
        let default = tracker.track(info("example.com")).expect("track default");
        assert_eq!(default.record().domain.source, DomainSource::Unknown);
        assert_eq!(default.record().domain.status, DomainStatus::Unknown);

        let tracked = tracker
            .track_with_domain(
                info("example.org"),
                ConnectionNetwork::Tcp,
                InboundType::Unknown,
                Vec::new(),
                DomainMetadata {
                    source: DomainSource::TlsSni,
                    status: DomainStatus::Known,
                },
            )
            .expect("track with domain");
        assert_eq!(tracked.record().domain.source, DomainSource::TlsSni);
        assert_eq!(tracked.record().domain.status, DomainStatus::Known);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn domain_metadata_strings_are_stable() {
        assert_eq!(DomainSource::Unknown.as_str(), "unknown");
        assert_eq!(DomainSource::ExplicitProxy.as_str(), "explicit-proxy");
        assert_eq!(DomainSource::FakeIp.as_str(), "fake-ip");
        assert_eq!(DomainSource::HttpHost.as_str(), "http-host");
        assert_eq!(DomainSource::TlsSni.as_str(), "tls-sni");
        assert_eq!(DomainSource::QuicSni.as_str(), "quic-sni");
        assert_eq!(DomainSource::DnsQuestion.as_str(), "dns-question");
        assert_eq!(DomainSource::DnsAssociation.as_str(), "dns-association");
        assert_eq!(DomainStatus::Known.as_str(), "known");
        assert_eq!(DomainStatus::Unknown.as_str(), "unknown");
        assert_eq!(DomainStatus::Ambiguous.as_str(), "ambiguous");
        assert_eq!(DomainStatus::Consensus.as_str(), "consensus");
        assert_eq!(DomainStatus::Conflict.as_str(), "conflict");
    }

    #[test]
    fn formats_rfc3339() {
        assert_eq!(format_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14T22:13:20Z"
        );
    }
}
