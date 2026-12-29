use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{StatusCode, Uri, header::UPGRADE};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;
use serde::Serialize;
use serde::ser::Serializer;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, Semaphore, broadcast, watch};
use tokio::time::{MissedTickBehavior, interval, timeout};
use xudao_common::{LogEvent, log_bus};
use xudao_core::Engine;
use xudao_core::tracker::{ConnectionRecord, TrackerSnapshot, format_rfc3339};

use super::{
    ApiState, WebSocketControl, accept_websocket, authorize, authorize_browser_origin,
    authorize_websocket, header_contains, read_websocket_control, websocket_query,
    write_websocket_frame,
};

const MAX_STREAMS: usize = 8;
const MIN_INTERVAL_MS: u64 = 250;
const DEFAULT_INTERVAL: Duration = Duration::from_secs(1);
const MAX_INTERVAL_MS: u64 = 60_000;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_os = "android"))]
const RSS_MAX_AGE: Duration = Duration::from_millis(500);

pub(super) struct Streams {
    snapshots: Subscribers,
    traffic: Subscribers,
    logs: Subscribers,
    rss: RssSampler,
}

impl Streams {
    pub(super) fn new(controller_closed: watch::Receiver<()>) -> Self {
        Self {
            snapshots: Subscribers::new(controller_closed.clone()),
            traffic: Subscribers::new(controller_closed.clone()),
            logs: Subscribers::new(controller_closed),
            rss: RssSampler::default(),
        }
    }
}

pub(super) async fn traffic(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    authorize_websocket(&state, &request)?;
    authorize_browser_origin(&state, request.headers())?;
    state
        .live
        .traffic
        .upgrade(request, || Feed::Traffic(Arc::clone(&state.engine)))
}

pub(super) async fn logs(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    authorize_websocket(&state, &request)?;
    authorize_browser_origin(&state, request.headers())?;
    state
        .live
        .logs
        .upgrade(request, || Feed::Logs(log_bus().subscribe()))
}

pub(super) async fn connections(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    if header_contains(request.headers(), UPGRADE, "websocket") {
        authorize_websocket(&state, &request)?;
        let interval = connection_interval(request.uri())?;
        upgrade_snapshot(&state, request, Snapshot::Connections, interval)
    } else {
        authorize(&state, request.headers())?;
        Ok(Json(Snapshot::Connections.read(&state).await?).into_response())
    }
}

pub(super) async fn memory(
    State(state): State<Arc<ApiState>>,
    request: Request,
) -> Result<Response, StatusCode> {
    if header_contains(request.headers(), UPGRADE, "websocket") {
        authorize_websocket(&state, &request)?;
        if !cfg!(any(target_os = "linux", target_os = "android")) {
            return Err(StatusCode::NOT_IMPLEMENTED);
        }
        upgrade_snapshot(&state, request, Snapshot::Memory, DEFAULT_INTERVAL)
    } else {
        authorize(&state, request.headers())?;
        Ok(Json(Snapshot::Memory.read(&state).await?).into_response())
    }
}

fn connection_interval(uri: &Uri) -> Result<Duration, StatusCode> {
    #[derive(Deserialize)]
    struct ConnectionQuery {
        interval: Option<String>,
    }

    let query: ConnectionQuery = websocket_query(uri)?;
    let Some(raw) = query.interval.filter(|value| !value.is_empty()) else {
        return Ok(DEFAULT_INTERVAL);
    };
    let millis = raw.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&millis) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Duration::from_millis(millis))
}

fn upgrade_snapshot(
    state: &Arc<ApiState>,
    request: Request,
    snapshot: Snapshot,
    period: Duration,
) -> Result<Response, StatusCode> {
    // Browsers do not enforce HTTP CORS on WebSocket handshakes.
    authorize_browser_origin(state, request.headers())?;
    state.live.snapshots.upgrade(request, || {
        Feed::Snapshots(Arc::clone(state), snapshot, period)
    })
}

struct Subscribers {
    slots: Arc<Semaphore>,
    controller_closed: watch::Receiver<()>,
}

impl Subscribers {
    fn new(controller_closed: watch::Receiver<()>) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(MAX_STREAMS)),
            controller_closed,
        }
    }

    fn upgrade(
        &self,
        request: Request,
        subscribe: impl FnOnce() -> Feed,
    ) -> Result<Response, StatusCode> {
        let response = accept_websocket(&request)?;
        let permit = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        // Subscribe after admission but before the client can act on the 101.
        let feed = subscribe();
        let mut controller_closed = self.controller_closed.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let run = async {
                match hyper::upgrade::on(request).await {
                    Ok(upgraded) => feed.serve(hyper_util::rt::TokioIo::new(upgraded)).await,
                    Err(error) => tracing::debug!(%error, "WebSocket upgrade failed"),
                }
            };
            tokio::select! {
                biased;
                _ = controller_closed.changed() => {},
                _ = run => {},
            }
        });
        Ok(response)
    }
}

enum Feed {
    Snapshots(Arc<ApiState>, Snapshot, Duration),
    Traffic(Arc<Engine>),
    Logs(broadcast::Receiver<LogEvent>),
}

impl Feed {
    async fn serve(self, stream: impl AsyncRead + AsyncWrite + Unpin) {
        let (mut reader, writer) = tokio::io::split(stream);
        // Keep at most one control reply pending. Hold the writer for a whole
        // frame so a ping cannot interrupt a partially written snapshot.
        let writer = Mutex::new(writer);
        let controls = async {
            loop {
                match read_websocket_control(&mut reader).await? {
                    WebSocketControl::Ping(bytes) => send_frame(&writer, 0x0a, &bytes).await?,
                    WebSocketControl::Close(bytes) => {
                        return send_frame(&writer, 0x08, &bytes).await;
                    }
                }
            }
        };
        let result = tokio::select! {
            result = controls => result,
            result = self.send(&writer) => result,
        };
        if let Err(error) = result {
            tracing::debug!(%error, "WebSocket closed");
        }
    }

    async fn send(self, writer: &Mutex<impl AsyncWrite + Unpin>) -> std::io::Result<()> {
        match self {
            Self::Snapshots(state, snapshot, period) => {
                let mut ticks = interval(period);
                ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
                loop {
                    ticks.tick().await;
                    // Serialize and drop the tracker records before waiting on the socket.
                    let payload = {
                        let value = match snapshot.read(&state).await {
                            Ok(value) => value,
                            Err(status) => {
                                tracing::debug!(%status, "WebSocket snapshot failed");
                                return Ok(());
                            }
                        };
                        serde_json::to_string(&value).map_err(std::io::Error::other)?
                    };
                    send_frame(writer, 0x01, payload.as_bytes()).await?;
                }
            }
            Self::Traffic(engine) => {
                let mut last = engine.tracker().totals();
                loop {
                    tokio::time::sleep(DEFAULT_INTERVAL).await;
                    let total = engine.tracker().totals();
                    let upload = total.0.saturating_sub(last.0);
                    let download = total.1.saturating_sub(last.1);
                    last = total;
                    let payload = format!("{{\"up\":{upload},\"down\":{download}}}");
                    send_frame(writer, 0x01, payload.as_bytes()).await?;
                }
            }
            Self::Logs(mut receiver) => loop {
                match receiver.recv().await {
                    Ok(event) => {
                        let payload = json!({ "type": event.level, "payload": event.message });
                        send_frame(writer, 0x01, payload.to_string().as_bytes()).await?;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            },
        }
    }
}

async fn send_frame(
    writer: &Mutex<impl AsyncWrite + Unpin>,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    timeout(WRITE_TIMEOUT, async {
        let mut writer = writer.lock().await;
        write_websocket_frame(&mut *writer, opcode, payload).await
    })
    .await?
}

enum Snapshot {
    Connections,
    Memory,
}

impl Snapshot {
    async fn read(&self, state: &ApiState) -> Result<SnapshotBody, StatusCode> {
        let rss = state.live.rss.bytes().await;
        match self {
            Self::Connections => {
                let TrackerSnapshot {
                    connections,
                    upload_total,
                    download_total,
                } = state.engine.tracker().snapshot();
                let quality = state.engine.tracker().udp_quality_snapshot();
                let quic_fallback = state.engine.quic_fallback_snapshot();
                let hysteria2_udp = state.engine.hysteria2_udp_snapshot();
                Ok(SnapshotBody::Connections(Box::new(ConnectionsSnapshot {
                    connections: Connections(connections),
                    download_total,
                    hysteria2_udp: Hysteria2UdpJson {
                        fragmented_sends: hysteria2_udp.fragmented_sends,
                        fragments_received: hysteria2_udp.fragments_received,
                        reassembled: hysteria2_udp.reassembled,
                        reassembly_drops: hysteria2_udp.reassembly_drops,
                        queue_drops: hysteria2_udp.queue_drops,
                    },
                    memory: rss.unwrap_or(0),
                    quic_fallback: QuicFallbackJson {
                        enabled: quic_fallback.enabled,
                        active_cooldowns: quic_fallback.active_cooldowns,
                        max_remaining_ms: quic_fallback.max_remaining_ms,
                        quic_stalls: quic_fallback.quic_stalls,
                        unanswered_initials: quic_fallback.unanswered_initials,
                        suppressed_initials: quic_fallback.suppressed_initials,
                        xudp_peer_errors: quic_fallback.xudp_peer_errors,
                    },
                    #[cfg(target_os = "linux")]
                    tcp_admission: {
                        let admission = state.engine.tcp_admission_snapshot();
                        TcpAdmissionJson {
                            accepted: admission.accepted,
                            active: admission.active,
                            emfile: admission.emfile,
                            enfile: admission.enfile,
                            handshake_timeouts: admission.handshake_timeouts,
                            limit: admission.limit,
                            rejected: admission.rejected,
                        }
                    },
                    udp_quality: UdpQualityJson {
                        first_replies: quality.first_replies,
                        quic_stalls: quality.quic_stalls,
                        relay_failures: quality.relay_failures,
                        setup_failures: quality.setup_failures,
                        unanswered_initials: quality.unanswered_initials,
                    },
                    #[cfg(target_os = "linux")]
                    udp_queues: {
                        let queues = state.engine.udp_queue_snapshot();
                        UdpQueuesJson {
                            flow_drops: queues.flow_drops,
                            ingress: UdpBudgetJson {
                                byte_drops: queues.ingress.byte_drops,
                                charged_bytes: queues.ingress.charged_bytes,
                                limit_bytes: queues.ingress.limit_bytes,
                                peak_bytes: queues.ingress.peak_bytes,
                            },
                            ingress_slot_drops: queues.ingress_slot_drops,
                            replies: UdpBudgetJson {
                                byte_drops: queues.replies.byte_drops,
                                charged_bytes: queues.replies.charged_bytes,
                                limit_bytes: queues.replies.limit_bytes,
                                peak_bytes: queues.replies.peak_bytes,
                            },
                            writer_slot_drops: queues.writer_slot_drops,
                        }
                    },
                    upload_total,
                })))
            }
            Self::Memory => Ok(SnapshotBody::Memory(MemorySnapshot {
                inuse: rss?,
                oslimit: 0,
            })),
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum SnapshotBody {
    Connections(Box<ConnectionsSnapshot>),
    Memory(MemorySnapshot),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsSnapshot {
    connections: Connections,
    download_total: u64,
    hysteria2_udp: Hysteria2UdpJson,
    memory: u64,
    quic_fallback: QuicFallbackJson,
    #[cfg(target_os = "linux")]
    tcp_admission: TcpAdmissionJson,
    udp_quality: UdpQualityJson,
    #[cfg(target_os = "linux")]
    udp_queues: UdpQueuesJson,
    upload_total: u64,
}

/// Serializes each record in place so no whole-array `Value` tree is built.
struct Connections(Vec<Arc<ConnectionRecord>>);

impl Serialize for Connections {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_seq(
            self.0
                .iter()
                .map(|record| ConnectionJson::new(record.as_ref())),
        )
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionJson<'a> {
    chains: Chains<'a>,
    download: u64,
    id: String,
    metadata: MetadataJson<'a>,
    rule: &'a str,
    rule_payload: &'static str,
    start: String,
    upload: u64,
}

impl<'a> ConnectionJson<'a> {
    fn new(record: &'a ConnectionRecord) -> Self {
        Self {
            chains: Chains(record),
            download: record.download(),
            id: record.id.to_string(),
            metadata: MetadataJson::new(record),
            rule: record.rule.as_deref().unwrap_or_default(),
            rule_payload: "",
            start: format_rfc3339(record.started),
            upload: record.upload(),
        }
    }
}

struct Chains<'a>(&'a ConnectionRecord);

impl Serialize for Chains<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_seq(self.0.chains())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MetadataJson<'a> {
    #[serde(rename = "destinationIP")]
    destination_ip: String,
    destination_port: String,
    #[cfg(target_os = "linux")]
    domain_source: &'static str,
    #[cfg(target_os = "linux")]
    domain_status: &'static str,
    host: &'a str,
    inbound_name: &'a str,
    inbound_port: u16,
    network: &'static str,
    process: &'a str,
    process_path: &'a str,
    remote_destination: &'a str,
    #[serde(rename = "sourceIP")]
    source_ip: String,
    source_port: String,
    #[serde(rename = "type")]
    inbound_type: &'static str,
    uid: u32,
}

impl<'a> MetadataJson<'a> {
    fn new(record: &'a ConnectionRecord) -> Self {
        Self {
            destination_ip: record
                .destination_ip
                .map(|address| address.to_string())
                .unwrap_or_default(),
            destination_port: record.destination_port.to_string(),
            #[cfg(target_os = "linux")]
            domain_source: record.domain.source.as_str(),
            #[cfg(target_os = "linux")]
            domain_status: record.domain.status.as_str(),
            host: record.host.as_deref().unwrap_or_default(),
            inbound_name: record.inbound.as_str(),
            inbound_port: record.inbound_port,
            network: record.network.as_str(),
            process: record.process_name.as_deref().unwrap_or_default(),
            process_path: record.process_path.as_deref().unwrap_or_default(),
            remote_destination: record.destination.as_str(),
            source_ip: record.source.ip().to_string(),
            source_port: record.source.port().to_string(),
            inbound_type: record.inbound_type.as_str(),
            uid: record.uid.unwrap_or(0),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UdpQualityJson {
    first_replies: u64,
    quic_stalls: u64,
    relay_failures: u64,
    setup_failures: u64,
    unanswered_initials: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QuicFallbackJson {
    enabled: bool,
    active_cooldowns: u64,
    max_remaining_ms: u64,
    quic_stalls: u64,
    unanswered_initials: u64,
    suppressed_initials: u64,
    xudp_peer_errors: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Hysteria2UdpJson {
    fragmented_sends: u64,
    fragments_received: u64,
    reassembled: u64,
    reassembly_drops: u64,
    queue_drops: u64,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TcpAdmissionJson {
    accepted: u64,
    active: usize,
    emfile: u64,
    enfile: u64,
    handshake_timeouts: u64,
    limit: usize,
    rejected: u64,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UdpQueuesJson {
    flow_drops: u64,
    ingress: UdpBudgetJson,
    ingress_slot_drops: u64,
    replies: UdpBudgetJson,
    writer_slot_drops: u64,
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UdpBudgetJson {
    byte_drops: u64,
    charged_bytes: usize,
    limit_bytes: usize,
    peak_bytes: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MemorySnapshot {
    inuse: u64,
    oslimit: u64,
}

#[derive(Default)]
struct RssSampler {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    sample: Arc<tokio::sync::Mutex<Option<RssSample>>>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct RssSample {
    at: tokio::time::Instant,
    bytes: Result<u64, StatusCode>,
}

impl RssSampler {
    async fn bytes(&self) -> Result<u64, StatusCode> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut sample = Arc::clone(&self.sample).lock_owned().await;
            if let Some(sample) = sample
                .as_ref()
                .filter(|sample| sample.at.elapsed() < RSS_MAX_AGE)
            {
                return sample.bytes;
            }
            // Keep the sample locked until the read completes even if the caller disconnects.
            tokio::task::spawn_blocking(move || {
                let bytes = read_rss_bytes().map_err(|error| {
                    tracing::debug!(%error, "failed to read process memory");
                    StatusCode::INTERNAL_SERVER_ERROR
                });
                *sample = Some(RssSample {
                    at: tokio::time::Instant::now(),
                    bytes,
                });
                bytes
            })
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Err(StatusCode::NOT_IMPLEMENTED)
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_rss_bytes() -> std::io::Result<u64> {
    use std::io::Read;

    const MAX_PROC_STATUS_BYTES: u64 = 64 * 1024;
    let file = std::fs::File::open("/proc/self/status")?;
    let mut status = String::new();
    file.take(MAX_PROC_STATUS_BYTES)
        .read_to_string(&mut status)?;
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "VmRSS is missing"))?;
    Ok(kib.saturating_mul(1024))
}

#[cfg(test)]
mod tests;
