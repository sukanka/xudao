use xudao_proxy::udp::QuicInitialFilter;

use super::*;
use crate::tracker::TrackedConnection;

/// Strict target resolution may use the full DNS sub-budget and fails closed.
const STRICT_TARGET_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// An optional lookup gets one short absolute deadline so a cold QUIC attempt
/// is not delayed by the full setup window.
const OPTIONAL_TARGET_RESOLVE_TIMEOUT: Duration = Duration::from_millis(1500);

/// The first automatic group is the only part of the admitted route that
/// can change on a QUIC retry. Keep the outer selectors in the tracked chain.
pub(super) struct RetryRoute<'a> {
    state: &'a EngineState,
    root: &'a str,
    keys: Option<balance::Keys>,
    selected: Option<Arc<Selections>>,
    rule: Option<String>,
}

impl<'a> RetryRoute<'a> {
    pub(super) fn capture(state: &'a EngineState, route: &Route<'_>) -> Option<Self> {
        let keys = route.udp.as_ref()?.keys;
        let (root, _) = state.groups.get_key_value(route.groups.first()?)?;
        Some(Self {
            state,
            root,
            keys,
            selected: None,
            rule: route.rule.clone(),
        })
    }

    pub(super) fn resolve(
        &mut self,
        port: u16,
        previous: Option<udp_route::Feedback<'_>>,
    ) -> Option<Route<'a>> {
        // Setup failures have no stall of their own. Keep the first handoff.
        if self.selected.is_none() {
            self.selected = previous?.stalled_selection.into_inner();
        }
        let admitted = self.selected.as_deref()?;
        let state = self.state;
        // Serialize only the synchronous route walk with selector writes. The
        // handler already owns its snapshot, even if a reload has retired it.
        let _guard = state.generation_active.read().ok()?;
        let current = state.group_selection.load();
        let mut route = if current.revision == admitted.revision {
            state.resolve_udp_route_keyed(self.root, None, port, self.keys)?
        } else {
            self.resolve_after_change(admitted, &current, port)?
        };
        route.rule = self.rule.clone();
        Some(route)
    }

    fn resolve_after_change(
        &self,
        admitted: &Selections,
        current: &Selections,
        port: u16,
    ) -> Option<Route<'a>> {
        // Follow the original selector prefix even if GLOBAL or a manual
        // selector now points elsewhere. Only the implicit GLOBAL is depth-free.
        let state = self.state;
        let mut name = self.root;
        let mut prefix = Vec::new();
        let implicit = usize::from(name == GLOBAL && !state.config.groups.contains_key(GLOBAL));
        loop {
            let (canonical, group) = state.find_group(name)?;
            if group.kind != GroupKind::Select {
                break;
            }
            if prefix.len() >= 16 + implicit {
                return None;
            }
            prefix.push(canonical.to_owned());
            name = admitted.member(canonical, group)?;
        }
        // A rejected retry must not publish a sticky choice. Check only the
        // selected path, while the planner still owns the pending elections.
        let mut remaining = 16 + implicit - prefix.len();
        let mut route = state.resolve_udp_route_if(name, None, port, self.keys, |name| {
            remaining = remaining.checked_sub(1)?;
            let group = state.groups.get(name)?;
            (group.kind != GroupKind::Select
                || current.member(name, group) == admitted.member(name, group))
            .then_some(())
        })?;
        prefix.append(&mut route.groups);
        route.groups = prefix;
        Some(route)
    }
}

/// Admission can retain a sniffed host even when the tracker is at capacity.
#[derive(Default)]
pub(super) struct RelayMeta<'a> {
    pub(super) fallback: Option<quic_fallback::Session<'a>>,
    pub(super) admission_deadline: Option<Instant>,
    pub(super) host: Option<&'a str>,
    /// The admitted flow may resolve a separate numeric wire target. This is
    /// never derived from sniffing and is cleared for IP-ASN pre-resolved flows.
    pub(super) wire_target: bool,
    pub(super) inbound_type: InboundType,
    pub(super) tracked: Option<&'a TrackedConnection>,
}

/// The relay reports each QUIC symptom at most once per session. Only the
/// automatic route's existing feedback can authorize a client retry.
struct QuicDiagnostics<'a> {
    route: &'a Route<'a>,
    target: &'a Target,
    meta: &'a RelayMeta<'a>,
    transport: &'static str,
    started: Instant,
}

impl<'a> QuicDiagnostics<'a> {
    fn new(route: &'a Route<'a>, target: &'a Target, meta: &'a RelayMeta<'a>) -> Option<Self> {
        if target.port != 443
            || (meta.fallback.is_none() && !tracing::event_enabled!(tracing::Level::DEBUG))
        {
            return None;
        }
        // Use only the protocol label. The outbound itself contains credentials.
        let transport = match route.outbound {
            ProxyOutbound::Hysteria2(_) => "Hysteria2",
            ProxyOutbound::Tuic(_) => "Tuic",
            ProxyOutbound::Socks5 { .. } => "Socks5",
            ProxyOutbound::Shadowsocks { .. } => "Shadowsocks",
            ProxyOutbound::Trojan { .. } => "Trojan",
            ProxyOutbound::Vless { .. } => "Vless",
            ProxyOutbound::Vmess { .. } => "Vmess",
            // Preserve existing observations for automatic groups containing DIRECT.
            ProxyOutbound::Direct if route.udp.is_some() => "Direct",
            _ => return None,
        };
        Some(Self {
            route,
            target,
            meta,
            transport,
            started: Instant::now(),
        })
    }

    fn report(&self, message: &'static str, retry: bool) {
        let record = self.meta.tracked.map(TrackedConnection::record);
        tracing::debug!(
            target = %TcpTarget(self.target),
            host = self.meta.host.or_else(|| self.target.domain()).map(tcp_log_host),
            outbound = log_outbound(self.route.outbound_name),
            transport = self.transport,
            inbound_type = self.meta.inbound_type.as_str(),
            connection_id = record.map(|r| r.id),
            upload_bytes = record.map(|r| r.upload()),
            download_bytes = record.map(|r| r.download()),
            elapsed_ms = self.started.elapsed().as_millis() as u64,
            retry,
            "{message}"
        );
    }
}

pub(super) fn log_outbound(name: &str) -> &str {
    if name.len() > 255
        || name.contains("://")
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        "<redacted>"
    } else {
        name
    }
}

impl udp::UdpObserver for QuicDiagnostics<'_> {
    fn on_reply(&self) {
        if let Some(feedback) = &self.route.udp {
            feedback.on_reply();
        }
    }

    fn on_unanswered_initials(&self) -> bool {
        let retry = self
            .route
            .udp
            .as_ref()
            .is_some_and(udp::UdpObserver::on_unanswered_initials);
        if let Some(session) = &self.meta.fallback {
            session.report(quic_fallback::Failure::UnansweredInitials);
        }
        self.report("[udp-quic-no-reply] unanswered QUIC Initials", retry);
        retry
    }

    fn on_quic_stall(&self) {
        if let Some(feedback) = &self.route.udp {
            feedback.on_quic_stall();
        }
        if let Some(session) = &self.meta.fallback {
            session.report(quic_fallback::Failure::Stall);
        }
        self.report("[udp-quic-stall] suspected QUIC stall after a reply", false);
    }

    fn on_relay_error(&self, error: &ProxyError) {
        if let Some(feedback) = &self.route.udp {
            feedback.on_relay_error(error);
        }
    }

    fn on_pending_receive_error(&self, error: &ProxyError) {
        self.on_relay_error(error);
        if matches!(error, ProxyError::XudpPeerError)
            && let Some(session) = &self.meta.fallback
        {
            session.report(quic_fallback::Failure::XudpPeerError);
        }
    }
}

#[cfg(target_os = "linux")]
const ISOLATED_NO_REPLY: &str = "unanswered QUIC Initials [udp-quic-no-reply]";

/// Keep the isolated policy's local timeout code without logging arbitrary peer errors.
pub(super) struct LogError<'a>(pub(super) &'a ProxyError);

impl fmt::Display for LogError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(target_os = "linux")]
        if let ProxyError::Timeout(reason) = self.0
            && reason == ISOLATED_NO_REPLY
        {
            return self.0.fmt(f);
        }
        TcpError(self.0).fmt(f)
    }
}

const MAX_SUPPRESSED_IDS: usize = 8;

/// The prefix belongs to earlier hosts and can never use the new route. The
/// remaining IDs belong to this host and recover at its original expiry.
pub(super) struct SuppressedInitials {
    ids: [sniff::QuicInitialConnection; MAX_SUPPRESSED_IDS],
    len: usize,
    previous: usize,
    until: Instant,
    overflow: bool,
    allowed: Option<sniff::QuicInitialConnection>,
}

impl SuppressedInitials {
    fn new(id: sniff::QuicInitialConnection, until: Instant) -> Self {
        Self {
            ids: [id; MAX_SUPPRESSED_IDS],
            len: 1,
            previous: 0,
            until,
            overflow: false,
            allowed: None,
        }
    }

    fn remember(&mut self, id: sniff::QuicInitialConnection) {
        if self.ids[..self.len].contains(&id) {
            return;
        }
        if self.len == MAX_SUPPRESSED_IDS {
            self.overflow = true;
            return;
        }
        self.ids[self.len] = id;
        self.len += 1;
    }

    fn handoff(&mut self, admitted: sniff::QuicInitialConnection) {
        // A bare packet from the new connection may have arrived before its SNI.
        if let Some(index) = self.ids[self.previous..self.len]
            .iter()
            .position(|id| *id == admitted)
        {
            self.len -= 1;
            self.ids[self.previous + index] = self.ids[self.len];
        }
        self.previous = self.len;
        // Never evict an old ID onto a different route. Under excess churn,
        // allow only the newly admitted Initial ID and all non-Initial data.
        if self.overflow || self.allowed.is_some() {
            self.allowed = Some(admitted);
            self.overflow = false;
        }
    }

    fn previous_host(&self, id: sniff::QuicInitialConnection) -> bool {
        self.ids[..self.previous].contains(&id) || self.allowed.is_some_and(|allowed| allowed != id)
    }
}

impl QuicInitialFilter for SuppressedInitials {
    fn discard_initial(&self, id: sniff::QuicInitialConnection) -> bool {
        self.previous_host(id)
            || ((self.overflow || self.ids[self.previous..self.len].contains(&id))
                && Instant::now() < self.until)
    }
}

pub(super) struct Client {
    pub(super) packets: udp::InboundPackets,
    pub(super) suppressed: Option<Box<SuppressedInitials>>,
    pub(super) replies: udp::OutboundReplies,
    pub(super) first_packet: Option<Vec<u8>>,
    /// Only successful traffic on a new session can restart the idle timer.
    pub(super) retry_deadline: Option<Instant>,
    /// Real client source used for sniffer address exclusions.
    pub(super) source: IpAddr,
}

type NewHost = Box<(domain::Lookup, sniff::Sniffed)>;

pub(super) enum Next {
    Retry,
    NewHost(NewHost, Instant),
}

enum Admission<'a> {
    Relay(Option<quic_fallback::Session<'a>>),
    NewHost(NewHost),
}

/// Resolve at most once per relay session, after admission and before the
/// outbound session opens. Returns a temporary numeric target for the wire
/// only; the admitted flow, rules, tracker and reply identity keep the domain.
async fn numeric_wire_target(
    state: &EngineState,
    route: &Route<'_>,
    target: &Target,
    meta: &RelayMeta<'_>,
) -> xudao_proxy::Result<Option<Target>> {
    // Only an authoritative Fake-IP reverse mapping of a domain on application
    // UDP/443 whose final admitted leaf is Hysteria2 may resolve a wire target.
    if target.port != 443
        || !meta.wire_target
        || !matches!(route.outbound, ProxyOutbound::Hysteria2(_))
    {
        return Ok(None);
    }
    #[cfg(target_os = "linux")]
    if state.shared.isolated_exec {
        return Ok(None);
    }
    if !state
        .sockets
        .permits(xudao_common::net::SocketPath::Hysteria2)
    {
        return Err(xudao_common::net::ProtectError.into());
    }
    let Some(host) = target.domain() else {
        return Ok(None);
    };
    let Some(address) =
        resolve_wire_address(state, state.resolver.resolve_protected_proxy_target(host)).await?
    else {
        return Ok(None);
    };
    Target::new(TargetHost::Ip(address), target.port).map(Some)
}

/// One protected lookup under a single absolute DNS sub-budget. Optional mode
/// is short so a cold QUIC attempt is never delayed by the full setup window;
/// strict mode may use the full budget and fails closed.
async fn resolve_wire_address<F>(
    state: &EngineState,
    lookup: F,
) -> xudao_proxy::Result<Option<IpAddr>>
where
    F: std::future::Future<Output = std::result::Result<Option<IpAddr>, DnsError>>,
{
    let strict = state.resolver.strict();
    let budget = if strict {
        STRICT_TARGET_RESOLVE_TIMEOUT
    } else {
        OPTIONAL_TARGET_RESOLVE_TIMEOUT
    };
    match tokio::time::timeout(budget, lookup).await {
        Ok(Ok(Some(address))) => Ok(Some(address)),
        // Optional mode keeps the original domain and never silently fails the
        // flow; strict never falls back to it.
        Ok(Ok(None)) if !strict => Ok(None),
        Ok(Ok(None)) => Err(protected_target_error(DnsError::Policy(
            "no protected target address was available",
        ))),
        Ok(Err(error)) => Err(protected_target_error(error)),
        // Optional expiry keeps the original domain on the original proxy and
        // never retries the lookup or re-enters DNS control traffic.
        Err(_) if !strict => Ok(None),
        // Strict expiry fails closed as a temporary DNS error, not a transport
        // timeout, so the setup classifier never cools a leaf.
        Err(_) => Err(protected_target_error(DnsError::Unavailable(
            "protected target resolution timed out".to_string(),
        ))),
    }
}

fn protected_target_error(error: DnsError) -> ProxyError {
    super::proxy_dns_error(
        error,
        format_args!("protected target resolution for Hysteria2 UDP failed"),
    )
}

impl Client {
    pub(super) async fn relay(
        &mut self,
        route: &Route<'_>,
        target: &Target,
        state: &EngineState,
        meta: Option<RelayMeta<'_>>,
    ) -> xudao_proxy::Result<Option<Next>> {
        let mut meta = meta.unwrap_or_default();
        let tracked = meta.tracked;
        let relay = async {
            if let Some(session) = meta.fallback.take() {
                let fresh_real_ip = self.retry_deadline.is_none() && target.ip().is_some();
                let deadline = self
                    .retry_deadline
                    .or(meta.admission_deadline)
                    .unwrap_or_else(|| Instant::now() + udp::UDP_IDLE_TIMEOUT);
                let Some(packet) = self.read_first(deadline).await? else {
                    return Ok(None);
                };
                if fresh_real_ip {
                    match self.admit_real_ip(state, target, session, deadline).await? {
                        None => return Ok(None),
                        Some(Admission::NewHost(host)) => {
                            return Ok(Some(Next::NewHost(host, deadline)));
                        }
                        Some(Admission::Relay(fallback)) => meta.fallback = fallback,
                    }
                } else {
                    meta.fallback = match session.admit(packet) {
                        Ok(session) => session,
                        Err(error) => return self.failed_attempt(error).await,
                    };
                }
            }
            #[cfg(target_os = "linux")]
            let path = state
                .shared
                .isolated_policy()
                .map(|policy| quality::UdpFeedback::new(policy, target, route.outbound_name));
            // One allocation per setup keeps the large dial future off the relay
            // state machine; it is dropped as soon as setup settles or cancels.
            let setup = setup_outbound(Box::pin(async {
                let resolved = numeric_wire_target(state, route, target, &meta).await?;
                let wire = resolved.as_ref().unwrap_or(target);
                route.outbound.connect_udp(wire, &state.dialer).await
            }));
            // A new SNI can change the route before the first send. Keep the
            // original admission budget even if the new outbound is DIRECT.
            let setup_deadline = self
                .retry_deadline
                .or(self.suppressed.as_ref().and(meta.admission_deadline));
            let result = match setup_deadline {
                #[cfg(target_os = "linux")]
                None if path.is_some() => tokio::select! {
                    biased;
                    _ = self.replies.closed() => return Ok(None),
                    result = setup => result,
                },
                None => setup.await,
                Some(deadline) => tokio::select! {
                    biased;
                    _ = self.replies.closed() => return Ok(None),
                    _ = tokio::time::sleep_until(deadline) => return Err(idle_error()),
                    result = setup => result,
                },
            };
            let session = match result {
                Ok(session) => session,
                Err(error) => {
                    #[cfg(target_os = "linux")]
                    if let Some(path) = &path {
                        path.failed();
                        return Err(error);
                    }
                    if let Some(feedback) = &route.udp {
                        feedback.on_setup_error(&error);
                    }
                    tracing::debug!(
                        target = %TcpTarget(target),
                        outbound = %log_outbound(route.outbound_name),
                        error = %LogError(&error),
                        "UDP outbound unavailable"
                    );
                    return self.failed_attempt(error).await;
                }
            };
            let counters = tracked.map(|connection| UdpCounters {
                upload: connection.upload_counter(),
                download: connection.download_counter(),
            });
            let diagnostics = QuicDiagnostics::new(route, target, &meta);
            let observer: Option<&dyn udp::UdpObserver> = match &diagnostics {
                Some(diagnostics) => Some(diagnostics),
                None => route.udp.as_ref().map(|feedback| feedback as _),
            };
            #[cfg(target_os = "linux")]
            let observer = path
                .as_ref()
                .map(|path| path as &dyn udp::UdpObserver)
                .or(observer);
            let exit = udp::run_queued_session(
                session,
                (&mut self.packets, &self.replies),
                udp::UDP_IDLE_TIMEOUT,
                counters,
                self.first_packet.take(),
                observer,
                self.suppressed.as_deref().map(|guard| guard as _),
            )
            .await;
            #[cfg(target_os = "linux")]
            if let Some(path) = path {
                // A policy stall ends this flow. Never hand its channels to a retry.
                return match exit {
                    Ok(None) => Ok(None),
                    Ok(Some(_)) => Err(ProxyError::Timeout(ISOLATED_NO_REPLY.into())),
                    Err(error) => {
                        // The relay can return Protocol or Unsupported while encoding
                        // a local datagram. Only transport failures implicate the path.
                        let failed = match &error {
                            ProxyError::Io(err) => {
                                xudao_common::net::is_transient_connection_error(err.kind())
                                    || err.kind() == io::ErrorKind::UnexpectedEof
                            }
                            ProxyError::Connect(_)
                            | ProxyError::Tls(..)
                            | ProxyError::Timeout(_) => true,
                            _ => false,
                        };
                        if failed {
                            path.failed();
                        }
                        Err(error)
                    }
                };
            }
            let Some(idle_deadline) = exit? else {
                return Ok(None);
            };
            self.wait_for_retry(idle_deadline).await
        };
        let Some(connection) = tracked else {
            return relay.await;
        };
        tokio::select! {
            biased;
            _ = connection.closed() => {
                tracing::debug!(
                    target = %TcpTarget(target),
                    outbound = %log_outbound(route.outbound_name),
                    "UDP flow closed through the API"
                );
                Ok(None)
            }
            result = relay => result,
        }
    }

    /// Dropping a real-IP handler would let a bare retransmission lose its
    /// routing name and match a different rule. Keep only the IDs and expiry
    /// while waiting on the original channels, before any outbound exists.
    async fn admit_real_ip<'a>(
        &mut self,
        state: &EngineState,
        target: &Target,
        session: quic_fallback::Session<'a>,
        deadline: Instant,
    ) -> xudao_proxy::Result<Option<Admission<'a>>> {
        let Some(original) = self
            .first_packet
            .as_deref()
            .and_then(sniff::quic_initial_connection)
        else {
            return Ok(Some(Admission::Relay(None)));
        };
        let Some(until) = session.suppress_until() else {
            return Ok(Some(Admission::Relay(Some(session))));
        };
        let guard = match &mut self.suppressed {
            Some(guard) => {
                guard.until = until;
                guard.remember(original);
                guard
            }
            None => self
                .suppressed
                .insert(Box::new(SuppressedInitials::new(original, until))),
        };
        let mut closed = std::pin::pin!(self.replies.closed());
        let mut idle = std::pin::pin!(tokio::time::sleep_until(deadline));
        loop {
            drop(self.first_packet.take());
            self.first_packet = tokio::select! {
                biased;
                _ = &mut closed => return Ok(None),
                _ = &mut idle => return Err(idle_error()),
                packet = self.packets.recv() => packet,
            };
            let Some(packet) = self.first_packet.as_deref() else {
                return Ok(None);
            };
            let Some(id) = sniff::quic_initial_connection(packet) else {
                return Ok(Some(Admission::Relay(None)));
            };
            if guard.previous_host(id) {
                continue;
            }
            if id != original
                && let Some(host) = state.new_quic_host(target, session.host(), packet, self.source)
            {
                guard.handoff(id);
                return Ok(Some(Admission::NewHost(Box::new(host))));
            }
            if Instant::now() >= guard.until {
                let Some(next) = session.suppress_until() else {
                    return Ok(Some(Admission::Relay(Some(session))));
                };
                guard.until = next;
            }
            if id != original {
                guard.remember(id);
            }
        }
    }

    /// Sniffing or a retry may already own the next datagram. Keep it for the
    /// relay and never restart the idle budget between outbound attempts.
    async fn read_first(&mut self, deadline: Instant) -> xudao_proxy::Result<Option<&[u8]>> {
        let mut closed = std::pin::pin!(self.replies.closed());
        let mut idle = std::pin::pin!(tokio::time::sleep_until(deadline));
        loop {
            let packet = tokio::select! {
                biased;
                _ = &mut closed => return Ok(None),
                _ = &mut idle => return Err(idle_error()),
                packet = async {
                    match self.first_packet.take() {
                        Some(packet) => Some(packet),
                        None => self.packets.recv().await,
                    }
                } => packet,
            };
            if let Some(guard) = &self.suppressed
                && let Some(id) = packet.as_deref().and_then(sniff::quic_initial_connection)
                && guard.discard_initial(id)
            {
                continue;
            }
            self.first_packet = packet;
            return Ok(self.first_packet.as_deref());
        }
    }

    async fn failed_attempt(&mut self, error: ProxyError) -> xudao_proxy::Result<Option<Next>> {
        let Some(deadline) = self.retry_deadline else {
            return Err(error);
        };
        // The next datagram may lack the original SNI. Keep the admitted rule
        // and channels across failed or suppressed replacements without replay.
        drop(self.first_packet.take());
        self.wait_for_retry(deadline).await
    }

    async fn wait_for_retry(
        &mut self,
        idle_deadline: Instant,
    ) -> xudao_proxy::Result<Option<Next>> {
        self.retry_deadline = Some(idle_deadline);
        Ok(self
            .read_first(idle_deadline)
            .await?
            .is_some()
            .then_some(Next::Retry))
    }

    /// A terminal failure authorizes no more sends. Keep the tuple occupied so
    /// neither the suppressed nor the failed host can lose its rule on a bare retry.
    pub(super) async fn finish_error(
        mut self,
        error: ProxyError,
        admission_deadline: Option<Instant>,
        tracked: Option<&TrackedConnection>,
    ) -> xudao_proxy::Result<()> {
        let Some(deadline) = self.suppressed.as_ref().and(admission_deadline) else {
            return Err(error);
        };
        let deadline = self
            .retry_deadline
            .map_or(deadline, |retry| retry.min(deadline));
        if Instant::now() >= deadline {
            return Err(error);
        }
        drop(self.first_packet.take());
        let mut closed = std::pin::pin!(client_closed(&self.replies, tracked));
        let mut idle = std::pin::pin!(tokio::time::sleep_until(deadline));
        loop {
            tokio::select! {
                biased;
                _ = &mut closed => return Ok(()),
                _ = &mut idle => return Err(error),
                packet = self.packets.recv() => {
                    if packet.is_none() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

pub(super) async fn client_closed(
    replies: &udp::OutboundReplies,
    tracked: Option<&TrackedConnection>,
) {
    match tracked {
        Some(connection) => tokio::select! {
            _ = connection.closed() => (),
            _ = replies.closed() => (),
        },
        None => replies.closed().await,
    }
}

pub(super) fn idle_error() -> ProxyError {
    ProxyError::Timeout(format!(
        "UDP flow idle for {}s",
        udp::UDP_IDLE_TIMEOUT.as_secs()
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::time;
    use tracing::span::{Attributes, Id, Record};
    use udp::UdpObserver;

    #[derive(Default)]
    struct QuicEvents(Mutex<Vec<BTreeMap<&'static str, String>>>);

    impl tracing::Subscriber for QuicEvents {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::DEBUG && metadata.is_event()
        }

        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = BTreeMap::new();
            event.record(
                &mut |field: &tracing::field::Field, value: &dyn fmt::Debug| {
                    fields.insert(field.name(), format!("{value:?}"));
                },
            );
            if fields
                .get("message")
                .is_some_and(|m| m.starts_with("[udp-quic-"))
            {
                self.0.lock().unwrap().push(fields);
            }
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            unreachable!()
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    const INITIAL: &[u8] =
        include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");

    fn adaptive_config() -> Config {
        xudao_config::parse_mihomo(
            "mixed-port: 7890
adaptive-quic: true
proxies:
  - {name: Hy, type: hysteria2, server: 127.0.0.1, port: 1, password: test}
  - {name: backup, type: hysteria2, server: 127.0.0.1, port: 2, password: test}
proxy-groups:
  - {name: manual, type: select, proxies: [Hy, backup]}
  - {name: auto, type: fallback, proxies: [backup, Hy]}
rules: ['MATCH,manual']",
        )
        .unwrap()
        .config
    }

    fn adaptive_engine() -> Engine {
        Engine::new(adaptive_config()).unwrap()
    }

    fn strict_engine() -> Engine {
        let mut config = adaptive_config();
        config.dns.enable = true;
        config.dns.strict = true;
        Engine::new(config).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn wire_target_only_follows_authoritative_fake_ip_hysteria_application_udp() {
        let _guard = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::new());
        let engine = adaptive_engine();
        let state = engine.current();
        let hysteria = state.resolve_udp_route("manual", None, 443).unwrap();
        assert!(matches!(hysteria.outbound, ProxyOutbound::Hysteria2(_)));
        let direct = state.resolve_udp_route(DIRECT, None, 443).unwrap();
        let domain = Target::parse_authority("video.test:443").unwrap();
        let eligible = RelayMeta {
            wire_target: true,
            ..RelayMeta::default()
        };

        // Every sentinel returns before any resolver call: missing provenance,
        // a non-Hysteria2 retry leaf, another port and a literal destination.
        assert!(
            numeric_wire_target(&state, &hysteria, &domain, &RelayMeta::default())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            numeric_wire_target(&state, &direct, &domain, &eligible)
                .await
                .unwrap()
                .is_none()
        );
        let other_port = Target::parse_authority("video.test:53").unwrap();
        assert!(
            numeric_wire_target(&state, &hysteria, &other_port, &eligible)
                .await
                .unwrap()
                .is_none()
        );
        let literal = Target::parse_authority("203.0.113.5:443").unwrap();
        assert!(
            numeric_wire_target(&state, &hysteria, &literal, &eligible)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn optional_target_resolution_has_one_short_deadline_and_keeps_the_domain() {
        let _guard = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::new());
        let pending = || std::future::pending::<std::result::Result<Option<IpAddr>, DnsError>>();

        // Optional lookups are bounded by one short absolute deadline and keep
        // the original domain on the original proxy.
        let loose = adaptive_engine();
        let loose_state = loose.current();
        let started = tokio::time::Instant::now();
        assert!(
            resolve_wire_address(&loose_state, pending())
                .await
                .unwrap()
                .is_none()
        );
        assert!(started.elapsed() >= OPTIONAL_TARGET_RESOLVE_TIMEOUT);
        assert!(started.elapsed() < STRICT_TARGET_RESOLVE_TIMEOUT);

        // Strict expiry is a typed temporary DNS error: fail closed, but the
        // setup classifier does not treat Dns as unavailable, so no cooldown.
        let strict = strict_engine();
        let strict_state = strict.current();
        let started = tokio::time::Instant::now();
        let error = resolve_wire_address(&strict_state, pending())
            .await
            .expect_err("strict expiry must fail closed");
        assert!(started.elapsed() >= STRICT_TARGET_RESOLVE_TIMEOUT);
        assert!(
            matches!(
                &error,
                ProxyError::Dns {
                    temporary: true,
                    ..
                }
            ),
            "strict expiry must be a temporary DNS error: {error:?}"
        );
    }

    fn video_flow() -> UdpFlow {
        let client = "127.0.0.1:12345".parse().unwrap();
        UdpFlow {
            client,
            target: Target::parse_authority("video.test:443").unwrap(),
            meta: ConnectionMeta {
                inbound: "local".into(),
                inbound_port: 7890,
                source: client,
                client_remote: None,
                process: None,
            },
        }
    }

    #[tokio::test(start_paused = true)]
    async fn explicit_fallback_works_without_debug_or_sniffing_and_keeps_udp_quality_neutral() {
        let _guard = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::new());
        let engine = adaptive_engine();
        let state = engine.current();
        let flow = state.lookup_target(video_flow().target).unwrap().flow;
        let before = engine.tracker().udp_quality_snapshot();
        for name in ["hy", "manual"] {
            let route = state.resolve_udp_route(name, None, 443).unwrap();
            assert_eq!(route.outbound_name, "Hy");
            let meta = RelayMeta {
                fallback: state
                    .quic_session(&route, &flow)
                    .unwrap()
                    .admit(INITIAL)
                    .unwrap(),
                ..RelayMeta::default()
            };
            let observer = QuicDiagnostics::new(&route, &flow.target, &meta).unwrap();
            if name == "hy" {
                assert!(!observer.on_unanswered_initials());
            }
            observer.on_reply();
            observer.on_quic_stall();
            observer.on_relay_error(&ProxyError::Io(io::ErrorKind::BrokenPipe.into()));
        }
        let (tx, packets) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        tx.try_send(INITIAL.to_vec()).unwrap();
        assert!(matches!(
            engine.handle_udp(video_flow(), packets, replies).await,
            Err(ProxyError::Rejected)
        ));
        assert_eq!(
            engine.quic_fallback_snapshot(),
            QuicFallbackSnapshot {
                enabled: true,
                active_cooldowns: 1,
                max_remaining_ms: 60_000,
                quic_stalls: 1,
                unanswered_initials: 1,
                xudp_peer_errors: 0,
                suppressed_initials: 1,
            }
        );
        assert_eq!(engine.tracker().udp_quality_snapshot(), before);
        assert_eq!(engine.tracker().totals(), (0, 0));
        assert!(engine.tracker().snapshot().connections.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_retry_uses_the_planned_backup_and_preserves_the_pin() {
        let engine = adaptive_engine();
        engine.select_group("auto", "Hy").unwrap();
        let state = engine.current();
        let flow = state.lookup_target(video_flow().target).unwrap().flow;
        let choose = || state.resolve_udp_route("auto", None, 443).unwrap();
        for route in [choose(), choose()] {
            assert_eq!(route.outbound_name, "Hy");
            let mut retry = RetryRoute::capture(&state, &route).unwrap();
            let meta = RelayMeta {
                fallback: state
                    .quic_session(&route, &flow)
                    .unwrap()
                    .admit(INITIAL)
                    .unwrap(),
                ..RelayMeta::default()
            };
            let observer = QuicDiagnostics::new(&route, &flow.target, &meta).unwrap();
            assert!(observer.on_unanswered_initials());
            let replacement = retry.resolve(443, route.udp).unwrap();
            assert_eq!(replacement.outbound_name, "backup");
            assert!(
                state
                    .quic_session(&replacement, &flow)
                    .unwrap()
                    .admit(INITIAL)
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(
            engine.tracker().udp_quality_snapshot().unanswered_initials,
            2
        );
        assert_eq!(engine.quic_fallback_snapshot().unanswered_initials, 2);
        assert_eq!(choose().outbound_name, "backup");
        time::advance(Duration::from_secs(30)).await;
        let recovered = choose();
        assert_eq!(recovered.outbound_name, "Hy");
        assert!(matches!(
            state
                .quic_session(&recovered, &flow)
                .unwrap()
                .admit(INITIAL),
            Err(ProxyError::Rejected)
        ));
        assert_eq!(engine.group_fixed("auto").as_deref(), Some("Hy"));
        assert_eq!(
            state
                .dns_route("auto", "video.test", 443, Network::Udp)
                .unwrap()
                .0,
            "Hy"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn first_read_reuses_buffered_data_and_observes_api_closure() {
        let (tx, packets) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        let mut client = Client {
            packets: udp::InboundPackets::Plain(packets),
            replies: udp::OutboundReplies::Plain(replies),
            first_packet: Some(INITIAL.to_vec()),
            retry_deadline: None,
            suppressed: None,
            source: "192.0.2.2".parse().unwrap(),
        };
        tx.try_send(vec![1]).unwrap();
        assert_eq!(
            client
                .read_first(Instant::now() + udp::UDP_IDLE_TIMEOUT)
                .await
                .unwrap(),
            Some(INITIAL)
        );
        assert_eq!(client.first_packet.take().unwrap(), INITIAL);
        assert_eq!(client.packets.recv().await, Some(vec![1]));
        client.first_packet = Some(INITIAL.to_vec());
        assert!(matches!(
            client.read_first(Instant::now()).await,
            Err(ProxyError::Timeout(_))
        ));

        let engine = adaptive_engine();
        let started = Instant::now();
        let (tx, packets) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        let relay = engine.handle_udp(video_flow(), packets, replies);
        let close = async {
            tokio::task::yield_now().await;
            let id = engine.tracker().snapshot().connections[0].id;
            assert!(engine.tracker().close(id));
        };
        let (result, ()) = tokio::join!(relay, close);
        result.unwrap();
        assert!(tx.is_closed());
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn explicit_quic_diagnostics_never_retry_or_record_health() {
        let config = xudao_config::parse_mihomo(
            "mixed-port: 7890
proxies:
  - {name: hy, type: hysteria2, server: private.test, port: 8443, password: private-token}
rules: ['MATCH,hy']",
        )
        .unwrap()
        .config;
        let state = Engine::new(config).unwrap().current();
        let route = state.resolve_udp_route("hy", None, 443).unwrap();
        let target = Target::parse_authority("[2001:db8::1]:443").unwrap();
        let meta = RelayMeta {
            host: Some("video.test"),
            inbound_type: InboundType::Tun,
            ..RelayMeta::default()
        };
        let before = state.shared.tracker.udp_quality_snapshot();
        assert!(route.udp.is_none());
        let events = Arc::new(QuicEvents::default());
        let _guard = tracing::subscriber::set_default(Arc::clone(&events));
        // Register both dispatchers before the first check. An unscoped thread
        // can cache `never` for the callsite while another test is capturing it.
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::new(), || {
            assert!(QuicDiagnostics::new(&route, &target, &meta).is_none());
        });
        let direct = state.resolve_udp_route(DIRECT, None, 443).unwrap();
        assert!(QuicDiagnostics::new(&direct, &target, &meta).is_none());
        let other = Target::parse_authority("video.test:8443").unwrap();
        assert!(QuicDiagnostics::new(&route, &other, &meta).is_none());

        let observer = QuicDiagnostics::new(&route, &target, &meta).unwrap();
        time::advance(Duration::from_secs(2)).await;
        assert!(!observer.on_unanswered_initials());
        observer.on_reply();
        time::advance(Duration::from_secs(4)).await;
        observer.on_quic_stall();
        observer.on_relay_error(&ProxyError::Io(io::ErrorKind::BrokenPipe.into()));
        assert_eq!(state.shared.tracker.udp_quality_snapshot(), before);

        let events = events.0.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events[0]["message"].starts_with("[udp-quic-no-reply]"));
        assert_eq!(events[0]["elapsed_ms"], "2000");
        assert!(events[1]["message"].starts_with("[udp-quic-stall]"));
        assert_eq!(events[1]["elapsed_ms"], "6000");
        for event in events.iter() {
            assert_eq!(event["target"], "[2001:db8::1]:443");
            assert_eq!(event["host"], "\"video.test\"");
            assert_eq!(event["outbound"], "\"hy\"");
            assert_eq!(event["transport"], "\"Hysteria2\"");
            assert_eq!(event["retry"], "false");
            assert!(!event.contains_key("connection_id"));
            assert!(event.values().all(|value| !value.contains("private")));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pending_xudp_peer_error_counts_once_and_pairs_with_another_reason() {
        let config = xudao_config::parse_mihomo(
            "mixed-port: 7890
adaptive-quic: true
proxies:
  - {name: silent, type: vless, server: 127.0.0.1, port: 9, uuid: 00000000-0000-0000-0000-000000000000, udp: true}
  - {name: backup, type: hysteria2, server: 127.0.0.1, port: 1, password: test}
proxy-groups:
  - {name: auto, type: fallback, proxies: [silent, backup]}
rules: ['MATCH,auto']",
        )
        .unwrap()
        .config;
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        let flow = state.lookup_target(video_flow().target).unwrap().flow;
        let route = state.resolve_udp_route("auto", None, 443).unwrap();
        assert_eq!(route.outbound_name, "silent");
        let target = Target::parse_authority("video.test:443").unwrap();
        let meta = || RelayMeta {
            fallback: state.quic_session(&route, &flow),
            ..RelayMeta::default()
        };
        let first_meta = meta();
        let observer = QuicDiagnostics::new(&route, &target, &first_meta).unwrap();
        // The regular path keeps one ordinary health event and no cache entry.
        observer.on_relay_error(&ProxyError::XudpPeerError);
        assert_eq!(engine.quic_fallback_snapshot().xudp_peer_errors, 0);
        assert_eq!(engine.tracker().udp_quality_snapshot().relay_failures, 1);
        // An ordinary pending error keeps one health event and no cache entry.
        observer.on_pending_receive_error(&ProxyError::Io(io::ErrorKind::ConnectionReset.into()));
        assert_eq!(engine.quic_fallback_snapshot().xudp_peer_errors, 0);
        assert_eq!(engine.tracker().udp_quality_snapshot().relay_failures, 2);
        // A pending typed receive error counts once for this session.
        observer.on_pending_receive_error(&ProxyError::XudpPeerError);
        assert_eq!(engine.quic_fallback_snapshot().xudp_peer_errors, 1);
        assert_eq!(engine.tracker().udp_quality_snapshot().relay_failures, 3);
        // A distinct session for the same host and leaf pairs the reasons.
        let second_meta = meta();
        let second = QuicDiagnostics::new(&route, &target, &second_meta).unwrap();
        second.on_unanswered_initials();
        let snapshot = engine.quic_fallback_snapshot();
        assert_eq!(snapshot.active_cooldowns, 1);
        assert_eq!(snapshot.max_remaining_ms, 60_000);
        assert_eq!(
            (snapshot.xudp_peer_errors, snapshot.unanswered_initials),
            (1, 1)
        );
    }

    #[test]
    fn plain_and_disabled_vless_do_not_qualify_a_pending_session() {
        // Plain is the native default without udp or packet_encoding; it keeps
        // the explicit transport failure. Disabled is mihomo `udp: false`.
        let plain = xudao_config::parse_native(
            r#"
version = 1
[inbounds.mixed]
listen = "127.0.0.1:7890"
[general]
adaptive_quic = true
[outbounds.silent]
type = "vless"
server = "127.0.0.1"
port = 9
uuid = "00000000-0000-0000-0000-000000000000"
[[rules]]
type = "match"
target = "silent"
"#,
        )
        .unwrap()
        .config;
        let state = Engine::new(plain).unwrap().current();
        let flow = state.lookup_target(video_flow().target).unwrap().flow;
        let route = state.resolve_udp_route("silent", None, 443).unwrap();
        assert!(state.quic_session(&route, &flow).is_none());

        let disabled = xudao_config::parse_mihomo(
            "mixed-port: 7890
adaptive-quic: true
proxies:
  - {name: silent, type: vless, server: 127.0.0.1, port: 9, uuid: 00000000-0000-0000-0000-000000000000, udp: false}
rules: ['MATCH,silent']",
        )
        .unwrap()
        .config;
        let state = Engine::new(disabled).unwrap().current();
        assert!(
            state.resolve_udp_route("silent", None, 443).is_none(),
            "explicit udp:false must be rejected before handoff"
        );
    }

    #[test]
    fn automatic_diagnostics_redact_untrusted_fields_and_keep_feedback_without_handoff() {
        let config = xudao_config::parse_mihomo(
            "mixed-port: 7890
proxies:
  - {name: only, type: socks5, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: auto, type: fallback, proxies: [only]}
rules: ['MATCH,auto']",
        )
        .unwrap()
        .config;
        let state = Engine::new(config).unwrap().current();
        let mut route = state.resolve_udp_route("auto", None, 443).unwrap();
        route.outbound_name = "only\nprivate";
        let target = Target::new(
            TargetHost::Domain("user:private@site.test/path".into()),
            443,
        )
        .unwrap();
        let meta = RelayMeta {
            host: Some("site.test\r\nprivate"),
            ..RelayMeta::default()
        };
        let events = Arc::new(QuicEvents::default());
        let _guard = tracing::subscriber::set_default(Arc::clone(&events));
        let observer = QuicDiagnostics::new(&route, &target, &meta).unwrap();
        assert!(!observer.on_unanswered_initials());
        observer.on_reply();
        observer.on_quic_stall();
        observer.on_relay_error(&ProxyError::Io(io::ErrorKind::BrokenPipe.into()));
        let quality = state.shared.tracker.udp_quality_snapshot();
        assert_eq!(quality.unanswered_initials, 1);
        assert_eq!(quality.first_replies, 1);
        assert_eq!(quality.quic_stalls, 1);
        assert_eq!(quality.relay_failures, 1);
        let events = events.0.lock().unwrap();
        assert_eq!(events.len(), 2);
        for event in events.iter() {
            assert_eq!(event["target"], "<redacted>:443");
            assert_eq!(event["host"], "\"<redacted>\"");
            assert_eq!(event["outbound"], "\"<redacted>\"");
            assert_eq!(event["retry"], "false");
            assert!(event.values().all(|value| !value.contains("private")));
        }
        assert_eq!(log_outbound(&"a".repeat(256)), "<redacted>");
        assert_eq!(log_outbound("proxy://user:private@host"), "<redacted>");
        let peer = ProxyError::Protocol("peer\nprivate".into());
        assert_eq!(LogError(&peer).to_string(), "protocol error");
        let isolated = ProxyError::Timeout(ISOLATED_NO_REPLY.into());
        assert_eq!(LogError(&isolated).to_string(), isolated.to_string());
    }

    #[test]
    fn a_pending_retry_keeps_the_admitted_selector_prefix_and_rejects_inner_redirects() {
        for change_inner in [false, true] {
            let config = xudao_config::parse_mihomo(
                "mixed-port: 7890
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1}
  - {name: b, type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: outer, type: select, proxies: [auto, DIRECT]}
  - {name: auto, type: fallback, proxies: [a, inner]}
  - {name: inner, type: select, proxies: [b, DIRECT]}
rules: ['MATCH,DIRECT']",
            )
            .unwrap()
            .config;
            let state = Engine::new(config).unwrap().current();
            state.select_group(GLOBAL, "outer").unwrap();
            let selected = state.group_selection.load_full();
            let before = Arc::strong_count(&selected);
            let route = state.resolve_udp_route(GLOBAL, None, 443).unwrap();
            let mut retry = RetryRoute::capture(&state, &route).unwrap();
            assert_eq!(Arc::strong_count(&selected), before);
            assert!(route.udp.as_ref().unwrap().on_unanswered_initials());
            state.select_group(GLOBAL, DIRECT).unwrap();
            state.select_group("outer", DIRECT).unwrap();
            if change_inner {
                state.select_group("inner", DIRECT).unwrap();
            }
            state.retire();
            let next = retry.resolve(443, route.udp);
            if change_inner {
                assert!(next.is_none());
            } else {
                let next = next.unwrap();
                assert_eq!(next.outbound_name, "b");
                assert_eq!(next.groups, [GLOBAL, "outer", "auto", "inner"]);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_observes_reply_closure_and_the_original_idle_deadline() {
        for close in [true, false] {
            let (tx, packets) = mpsc::channel(1);
            let (replies, mut rx) = mpsc::channel(1);
            let started = Instant::now();
            if close {
                rx.close();
            }
            let result = Client {
                packets: udp::InboundPackets::Plain(packets),
                replies: udp::OutboundReplies::Plain(replies),
                first_packet: None,
                retry_deadline: None,
                suppressed: None,
                source: "192.0.2.2".parse().unwrap(),
            }
            .wait_for_retry(started + Duration::from_secs(5))
            .await;
            if close {
                assert!(matches!(result, Ok(None)));
                assert_eq!(started.elapsed(), Duration::ZERO);
            } else {
                assert!(matches!(result, Err(ProxyError::Timeout(_))));
                assert_eq!(started.elapsed(), Duration::from_secs(5));
            }
            assert!(tx.is_closed());
        }
    }

    fn cool_backup(state: &EngineState, host: &str) -> domain::FlowTarget {
        let flow = state
            .lookup_target(Target::new(TargetHost::Domain(host.into()), 443).unwrap())
            .unwrap()
            .flow;
        let backup = state.resolve_udp_route("backup", None, 443).unwrap();
        for _ in 0..2 {
            state
                .quic_session(&backup, &flow)
                .unwrap()
                .admit(INITIAL)
                .unwrap()
                .unwrap()
                .report(quic_fallback::Failure::Stall);
        }
        flow
    }

    fn real_ip_config(sniff: bool) -> Config {
        let mut config = adaptive_config();
        config.rules = ["DOMAIN,example.com,backup", "MATCH,DIRECT"]
            .map(|rule| Rule::parse_mihomo(rule).unwrap())
            .to_vec();
        config.sniffer.enable = sniff;
        config.sniffer.parse_pure_ip = true;
        config.sniffer.protocols.insert(
            xudao_config::SnifferProtocol::Quic,
            vec![xudao_config::PortRange::new(443, 443).unwrap()],
        );
        config
    }

    #[tokio::test(start_paused = true)]
    async fn real_ip_suppression_pins_the_route_through_bare_retries_until_cancel_or_idle() {
        use std::task::{Context, Poll, Waker};

        for sniff in [true, false] {
            let engine = Arc::new(Engine::new(real_ip_config(sniff)).unwrap());
            cool_backup(&engine.current(), "example.com");
            let mut flow = video_flow();
            flow.target = Target::parse_authority("127.0.0.1:443").unwrap();
            if !sniff {
                engine
                    .shared
                    .domain_map
                    .insert(flow.target.ip().unwrap(), "example.com", 60);
            }
            let handler = Arc::clone(&engine).queued_udp().unwrap();
            let queues = handler.queues();
            let (tx, packets) = mpsc::channel(1);
            let (replies, mut rx) = mpsc::channel(1);
            let mut relay = std::pin::pin!(handler.handle_queued_udp(
                flow,
                udp::InboundPackets::Charged(packets),
                udp::OutboundReplies::Charged(replies, Arc::clone(&queues)),
                InboundType::Tun,
            ));
            let start = Instant::now();
            let quality = engine.tracker().udp_quality_snapshot();
            let mut cx = Context::from_waker(Waker::noop());
            assert!(relay.as_mut().poll(&mut cx).is_pending());
            time::advance(Duration::from_secs(1)).await;
            tx.try_send(queues.try_ingress(INITIAL).unwrap()).unwrap();
            assert!(relay.as_mut().poll(&mut cx).is_pending());
            let id = engine.tracker().snapshot().connections[0].id;
            let mut bare = INITIAL.to_vec();
            bare[600] ^= 1;
            assert!(sniff::is_quic_initial(&bare));
            assert!(sniff::parse_quic_initial(&bare).is_none());
            // Losing the unique DNS association must not change this admission.
            engine
                .shared
                .domain_map
                .insert(Ipv4Addr::LOCALHOST.into(), "other.test", 60);
            for gap in [2, 56] {
                time::advance(Duration::from_secs(gap)).await;
                tx.try_send(queues.try_ingress(&bare).unwrap()).unwrap();
                assert!(relay.as_mut().poll(&mut cx).is_pending());
                let tracked = engine.tracker().snapshot();
                assert_eq!(tracked.connections.len(), 1);
                let record = &tracked.connections[0];
                assert_eq!(record.id, id);
                assert_eq!(record.host.as_deref(), Some("example.com"));
                assert_eq!(record.rule.as_deref(), Some("Domain,example.com"));
                assert_eq!(record.outbound, "backup");
                assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
                assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 1);
                assert_eq!(engine.tracker().totals(), (0, 0));
            }
            assert_eq!(engine.quic_fallback_snapshot().max_remaining_ms, 1_000);
            assert_eq!(engine.tracker().udp_quality_snapshot(), quality);
            if sniff {
                assert!(engine.tracker().close(id));
                tx.try_send(queues.try_ingress(&bare).unwrap()).unwrap();
                assert!(matches!(relay.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
            } else {
                assert!(matches!(relay.await, Err(ProxyError::Timeout(_))));
                assert_eq!(start.elapsed(), udp::UDP_IDLE_TIMEOUT);
            }
            assert!(tx.is_closed());
            assert!(rx.recv().await.is_none());
            assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
            assert!(engine.tracker().snapshot().connections.is_empty());
        }
    }

    // Keep admission on port 443. Use an ephemeral loopback socket to inspect
    // the relay's exact uploads without requiring a privileged bind.
    async fn assert_direct_uploads(
        mut client: Client,
        state: &EngineState,
        route: &Route<'_>,
        expected: &[&[u8]],
    ) {
        assert_eq!(route.outbound_name, DIRECT);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let peer = UdpSocket::bind((ip, 0)).await.unwrap();
        let target = Target::new(TargetHost::Ip(ip), peer.local_addr().unwrap().port()).unwrap();
        let meta = RelayMeta {
            admission_deadline: Some(Instant::now() + udp::UDP_IDLE_TIMEOUT),
            ..RelayMeta::default()
        };
        time::timeout(Duration::from_secs(3), async {
            assert!(
                client
                    .relay(route, &target, state, Some(meta))
                    .await
                    .unwrap()
                    .is_none()
            );
            let mut buf = [0; 1500];
            for &packet in expected {
                let size = peer.recv(&mut buf).await.unwrap();
                assert!(&buf[..size] == packet, "unexpected datagram on DIRECT");
            }
            assert_eq!(
                peer.try_recv(&mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn held_admission_forwards_only_ordinary_data_or_a_new_initial_after_expiry() {
        let engine = Engine::new(real_ip_config(true)).unwrap();
        let state = engine.current();
        let flow = cool_backup(&state, "example.com");
        let route = state.resolve_udp_route("backup", None, 443).unwrap();
        let target = Target::parse_authority("127.0.0.1:443").unwrap();
        time::advance(Duration::from_secs(30)).await;
        let mut bare = INITIAL.to_vec();
        bare[600] ^= 1;
        for (payload, wait) in [(vec![0x40; 1200], 0), (bare, 30)] {
            let (tx, packets) = mpsc::channel(2);
            let (replies, _rx) = mpsc::channel(1);
            let mut client = Client {
                packets: udp::InboundPackets::Plain(packets),
                replies: udp::OutboundReplies::Plain(replies),
                first_packet: Some(INITIAL.to_vec()),
                retry_deadline: None,
                suppressed: None,
                source: "192.0.2.2".parse().unwrap(),
            };
            let deadline = Instant::now() + udp::UDP_IDLE_TIMEOUT;
            let session = state.quic_session(&route, &flow).unwrap();
            let admit = client.admit_real_ip(&state, &target, session, deadline);
            let send = async {
                time::advance(Duration::from_secs(wait)).await;
                tx.try_send(payload.clone()).unwrap();
            };
            let (result, ()) = tokio::join!(biased; admit, send);
            let Some(Admission::Relay(fallback)) = result.unwrap() else {
                panic!("the admitted route must keep the next usable packet")
            };
            assert_eq!(fallback.is_some(), wait != 0);
            // Use a local DIRECT sink in place of the Hysteria2 transport.
            // Opening the relay on ordinary traffic must keep the ID guard.
            tx.try_send(INITIAL.to_vec()).unwrap();
            tx.try_send(b"end".to_vec()).unwrap();
            drop(tx);
            let direct = state.resolve_udp_route(DIRECT, None, 443).unwrap();
            let mut expected = vec![payload.as_slice()];
            if wait != 0 {
                expected.push(INITIAL);
            }
            expected.push(b"end");
            time::resume();
            assert_direct_uploads(client, &state, &direct, &expected).await;
            time::pause();
        }
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 2);
    }

    // Both RFC fixtures name example.com. Capture a second genuine ClientHello
    // on loopback so a bare retry has no DNS association to support its rule.
    async fn other_initial() -> Vec<u8> {
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let outbound = ProxyOutbound::Tuic(TuicOutbound::new(
            "127.0.0.1",
            peer.local_addr().unwrap().port(),
            [1; 16],
            "test",
            Some("other.test"),
        ));
        let dialer = Dialer::default();
        let target = Target::parse_authority("127.0.0.1:443").unwrap();
        let mut packet = vec![0; 1500];
        let size = tokio::select! {
            size = peer.recv(&mut packet) => size.unwrap(),
            _ = outbound.connect_udp(&target, &dialer) => panic!("expected an Initial before setup completes"),
            _ = time::sleep(Duration::from_secs(3)) => panic!("missing loopback Initial"),
        };
        packet.truncate(size);
        assert_eq!(
            sniff::parse_quic_initial(&packet).unwrap().domain,
            "other.test"
        );
        packet
    }

    fn bare_retry(mut initial: Vec<u8>) -> Vec<u8> {
        let id = sniff::quic_initial_connection(&initial).unwrap();
        // Corrupt only the encrypted payload so the SNI is unavailable on retry.
        initial[90] ^= 1;
        assert!(sniff::parse_quic_initial(&initial).is_none());
        assert!(sniff::quic_initial_connection(&initial) == Some(id));
        initial
    }

    #[test]
    fn skipped_destination_rejects_a_guarded_quic_host_change() {
        let config = |skip: &str| {
            xudao_config::parse_mihomo(&format!(
                "mixed-port: 7890
sniffer:
  enable: true
  parse-pure-ip: true
{skip}  sniff:
    QUIC: {{ports: [443]}}
rules: ['MATCH,DIRECT']"
            ))
            .unwrap()
            .config
        };
        let target = Target::parse_authority("127.0.0.1:443").unwrap();
        let source = "198.51.100.7".parse().unwrap();
        let excluded = Engine::new(config("  skip-dst-address: [127.0.0.1/32]\n"))
            .unwrap()
            .current();
        assert!(
            excluded
                .new_quic_host(&target, "old.test", INITIAL, source)
                .is_none()
        );
        let source_excluded = Engine::new(config("  skip-src-address: [198.51.100.0/24]\n"))
            .unwrap()
            .current();
        assert!(
            source_excluded
                .new_quic_host(&target, "old.test", INITIAL, source)
                .is_none()
        );
        let admitted = Engine::new(config("")).unwrap().current();
        let (lookup, found) = admitted
            .new_quic_host(&target, "old.test", INITIAL, source)
            .expect("accepted new host");
        assert_eq!(found.domain, "example.com");
        assert_eq!(lookup.flow.target, target);
    }

    #[tokio::test]
    async fn rejected_new_host_keeps_both_bare_retries_off_direct_until_the_original_deadline() {
        let original = other_initial().await;
        time::pause();
        let mut config = real_ip_config(true);
        config.rules = [
            "DOMAIN,other.test,backup",
            "DOMAIN,example.com,REJECT",
            "MATCH,DIRECT",
        ]
        .map(|rule| Rule::parse_mihomo(rule).unwrap())
        .to_vec();
        config.inbounds.clear();
        let sockets = Arc::new(xudao_common::net::ProtectorSlot::default());
        sockets
            .install(|_: std::os::fd::BorrowedFd<'_>| Err(ProtectError))
            .unwrap();
        let engine =
            Engine::new_protected(config, OutboundSockets::protected(Arc::clone(&sockets)))
                .unwrap();
        cool_backup(&engine.current(), "other.test");
        let mut flow = video_flow();
        flow.target = Target::parse_authority("127.0.0.1:443").unwrap();
        let state = engine.current();
        let (_, bare_route) = state
            .select_flow(
                state.lookup_target(flow.target.clone()).unwrap(),
                None,
                &mut flow.meta,
                Network::Udp,
            )
            .await
            .unwrap();
        assert_eq!(bare_route.outbound_name, DIRECT);
        let (tx, packets) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        assert!(
            sniff::quic_initial_connection(&original) != sniff::quic_initial_connection(INITIAL)
        );
        let start = Instant::now();
        let quality = engine.tracker().udp_quality_snapshot();
        tx.try_send(original.clone()).unwrap();
        let mut relay = std::pin::pin!(engine.handle_udp(flow, packets, replies));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        let first = engine.tracker().snapshot().connections[0].id;
        let bare = bare_retry(INITIAL.to_vec());
        tx.try_send(bare.clone()).unwrap();
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        assert_eq!(engine.tracker().snapshot().connections[0].id, first);
        time::advance(Duration::from_secs(10)).await;
        tx.try_send(INITIAL.to_vec()).unwrap();
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        let rejected = engine.tracker().snapshot().connections[0].clone();
        assert_ne!(rejected.id, first);
        assert_eq!(rejected.outbound, REJECT);
        for packet in [bare, bare_retry(original)] {
            time::advance(Duration::from_secs(24)).await;
            tx.try_send(packet).unwrap();
            assert!(relay.as_mut().poll(&mut cx).is_pending());
            assert_eq!(tx.capacity(), 1);
            assert_eq!(engine.tracker().snapshot().connections[0].id, rejected.id);
            assert_eq!(engine.tracker().totals(), (0, 0));
        }
        assert!(matches!(relay.await, Err(ProxyError::Rejected)));
        // Pausing after the loopback handshake can put expiry between timer ticks.
        let deadline = start + udp::UDP_IDLE_TIMEOUT;
        assert!((deadline..deadline + Duration::from_millis(2)).contains(&Instant::now()));
        assert!(tx.is_closed());
        assert!(engine.tracker().snapshot().connections.is_empty());
        let fallback = engine.quic_fallback_snapshot();
        assert_eq!(fallback.active_cooldowns, 0);
        assert_eq!(fallback.suppressed_initials, 1);
        assert_eq!(fallback.quic_stalls, 2); // Only the pair that cooled A.
        assert_eq!(fallback.unanswered_initials, 0);
        assert_eq!(engine.tracker().udp_quality_snapshot(), quality);
        assert_eq!(engine.tracker().totals(), (0, 0));
        assert_eq!(
            sockets.failures(),
            0,
            "no outbound socket should be attempted"
        );
    }

    #[tokio::test]
    async fn failed_host_selection_holds_the_tuple_until_reply_closure() {
        let original = other_initial().await;
        time::pause();
        let mut config = real_ip_config(true);
        config.rules = vec![Rule::parse_mihomo("DOMAIN,other.test,backup").unwrap()];
        let engine = Engine::new(config).unwrap();
        cool_backup(&engine.current(), "other.test");
        let mut flow = video_flow();
        flow.target = Target::parse_authority("127.0.0.1:443").unwrap();
        let (tx, packets) = mpsc::channel(2);
        let (replies, rx) = mpsc::channel(1);
        tx.try_send(original.clone()).unwrap();
        tx.try_send(INITIAL.to_vec()).unwrap();
        let mut relay = std::pin::pin!(engine.handle_udp(flow, packets, replies));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        let start = Instant::now();
        engine.set_mode(Mode::Direct).unwrap();
        tx.try_send(bare_retry(original)).unwrap();
        assert!(relay.as_mut().poll(&mut cx).is_pending());
        assert_eq!(tx.capacity(), 2);
        drop(rx);
        relay.await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(engine.tracker().totals(), (0, 0));
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 1);
        assert!(tx.is_closed());
    }

    #[tokio::test]
    async fn relay_failure_after_handoff_keeps_the_guard_until_api_close() {
        use tokio::io::AsyncWriteExt;

        let original = other_initial().await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let config = xudao_config::parse_mihomo(&format!(
            "mixed-port: 7890
adaptive-quic: true
sniffer: {{enable: true, parse-pure-ip: true, sniff: {{QUIC: {{ports: [443]}}}}}}
proxies:
  - {{name: silent, type: vless, server: 127.0.0.1, port: {}, uuid: 00000000-0000-0000-0000-000000000000, udp: true}}
  - {{name: backup, type: hysteria2, server: 127.0.0.1, port: 1, password: test}}
proxy-groups:
  - {{name: auto, type: fallback, proxies: [silent, backup]}}
rules: ['DOMAIN,other.test,backup', 'DOMAIN,example.com,auto', 'MATCH,DIRECT']", listener.local_addr().unwrap().port()
        )).unwrap().config;
        let engine = Engine::new(config).unwrap();
        cool_backup(&engine.current(), "other.test");
        let mut flow = video_flow();
        flow.target = Target::parse_authority("127.0.0.1:443").unwrap();
        let (tx, packets) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        let drive = async {
            tx.send(original.clone()).await.unwrap();
            tx.send(INITIAL.to_vec()).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            // Wait for the XUDP frame to start before closing the write side.
            // EOF confirms the failed outbound has been dropped.
            let mut upload = vec![0; 64];
            peer.read_exact(&mut upload).await.unwrap();
            peer.shutdown().await.unwrap();
            peer.read_to_end(&mut upload).await.unwrap();
            assert!(upload.ends_with(INITIAL));
            assert_eq!(engine.tracker().udp_quality_snapshot().relay_failures, 1);
            tx.send(bare_retry(original)).await.unwrap();
            tx.send(bare_retry(INITIAL.to_vec())).await.unwrap();
            drop(tx.reserve().await.unwrap());
            let tracked = engine.tracker().snapshot();
            assert_eq!(tracked.connections[0].outbound, "silent");
            assert!(engine.tracker().close(tracked.connections[0].id));
        };
        time::timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(engine.handle_udp(flow, packets, replies), drive);
            result.unwrap();
        })
        .await
        .unwrap();
        assert!(tx.is_closed());
        assert_eq!(engine.tracker().totals(), (INITIAL.len() as u64, 0));
        assert_eq!(engine.tracker().udp_quality_snapshot().relay_failures, 1);
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 1);
    }

    #[tokio::test]
    async fn suppressed_initials_cannot_follow_a_new_host_onto_direct() {
        let mut config = real_ip_config(true);
        config.rules = [
            "DOMAIN,other.test,backup",
            "DOMAIN,example.com,DIRECT",
            "MATCH,REJECT",
        ]
        .map(|rule| Rule::parse_mihomo(rule).unwrap())
        .to_vec();
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        cool_backup(&state, "other.test");
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let target = Target::new(TargetHost::Ip(ip), 443).unwrap();
        let mut meta = video_flow().meta;
        state.shared.domain_map.insert(ip, "other.test", 60);
        let (a, route) = state
            .select_flow(
                state.lookup_target(target).unwrap(),
                None,
                &mut meta,
                Network::Udp,
            )
            .await
            .unwrap();
        assert_eq!(route.outbound_name, "backup");
        let mut suppressed = INITIAL.to_vec();
        suppressed[6] ^= 1;
        let mut retry = suppressed.clone();
        retry[600] ^= 1;
        assert!(sniff::parse_quic_initial(&suppressed).is_none());
        assert!(
            sniff::quic_initial_connection(&retry) == sniff::quic_initial_connection(&suppressed)
        );
        let (tx, packets) = mpsc::channel(6);
        let (replies, _rx) = mpsc::channel(1);
        let mut client = Client {
            packets: udp::InboundPackets::Plain(packets),
            replies: udp::OutboundReplies::Plain(replies),
            first_packet: Some(suppressed),
            retry_deadline: None,
            suppressed: None,
            source: "192.0.2.2".parse().unwrap(),
        };
        state.shared.domain_map.insert(ip, "example.com", 60);
        let mut another = retry.clone();
        another[6] ^= 3;
        let mut b_retry = INITIAL.to_vec();
        b_retry[600] ^= 2;
        tx.try_send(another.clone()).unwrap();
        tx.try_send(b_retry.clone()).unwrap(); // B's SNI is not available yet.
        tx.try_send(INITIAL.to_vec()).unwrap();
        tx.try_send(retry).unwrap();
        tx.try_send(another).unwrap();
        b_retry[601] ^= 1;
        tx.try_send(b_retry.clone()).unwrap();
        drop(tx);
        let admission = RelayMeta {
            fallback: state.quic_session(&route, &a),
            ..RelayMeta::default()
        };
        let Some(Next::NewHost(host, _)) = client
            .relay(&route, &a.target, &state, Some(admission))
            .await
            .unwrap()
        else {
            panic!("the new SNI should select its own route")
        };
        let (lookup, found) = *host;
        let (b, route) = state
            .select_flow(lookup, Some(found), &mut meta, Network::Udp)
            .await
            .unwrap();
        assert_eq!(b.quic_host(), Some("example.com"));
        assert_direct_uploads(client, &state, &route, &[INITIAL, &b_retry]).await;
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn earlier_initials_stay_off_later_routes_across_expiry_and_capacity_pressure() {
        let id = |suffix: u8| {
            let mut packet = INITIAL.to_vec();
            packet[6] ^= suffix;
            sniff::quic_initial_connection(&packet).unwrap()
        };
        let until = Instant::now() + Duration::from_secs(10);
        let mut guard = SuppressedInitials::new(id(0), until);
        guard.handoff(id(1));
        guard.remember(id(1));
        guard.handoff(id(2));
        guard.remember(id(2));
        assert!(guard.discard_initial(id(2)));
        time::advance(Duration::from_secs(10)).await;
        assert!(guard.discard_initial(id(0)));
        assert!(guard.discard_initial(id(1)));
        assert!(!guard.discard_initial(id(2)));
        guard.until = Instant::now() + Duration::from_secs(60);
        for i in 3..=MAX_SUPPRESSED_IDS as u8 {
            guard.remember(id(i));
        }
        assert!(guard.overflow);
        guard.handoff(id(99));
        assert!(!guard.discard_initial(id(99)));
        for i in 0..=MAX_SUPPRESSED_IDS as u8 {
            assert!(guard.discard_initial(id(i)));
        }
    }

    #[tokio::test]
    async fn automatic_handoff_and_failed_setup_skip_foreign_initials_without_restarting_idle() {
        let mut config = real_ip_config(true);
        config.groups.get_mut("auto").unwrap().members = vec![DIRECT.into(), "backup".into()];
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        let route = state.resolve_udp_route("auto", None, 443).unwrap();
        assert_eq!(route.outbound_name, DIRECT);
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let remote = peer.local_addr().unwrap();
        let target = Target::new(TargetHost::Ip(remote.ip()), remote.port()).unwrap();
        let mut old = INITIAL.to_vec();
        old[6] ^= 1;
        let mut guard = SuppressedInitials::new(
            sniff::quic_initial_connection(&old).unwrap(),
            Instant::now() + Duration::from_secs(60),
        );
        guard.handoff(sniff::quic_initial_connection(INITIAL).unwrap());
        let (tx, packets) = mpsc::channel(2);
        let (replies, _rx) = mpsc::channel(1);
        let mut client = Client {
            packets: udp::InboundPackets::Plain(packets),
            replies: udp::OutboundReplies::Plain(replies),
            first_packet: Some(INITIAL.to_vec()),
            retry_deadline: None,
            suppressed: Some(Box::new(guard)),
            source: "192.0.2.2".parse().unwrap(),
        };
        let drive = async {
            let mut buf = [0; 1500];
            for gap in [250, 2000] {
                let len = peer.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], INITIAL);
                time::pause();
                time::advance(Duration::from_millis(gap)).await;
                time::resume();
                if gap == 2000 {
                    tx.send(old.clone()).await.unwrap();
                }
                tx.send(INITIAL.to_vec()).await.unwrap();
            }
        };
        let (result, ()) = time::timeout(Duration::from_secs(5), async {
            tokio::join!(client.relay(&route, &target, &state, None), drive)
        })
        .await
        .unwrap();
        let Some(Next::Retry) = result.unwrap() else {
            panic!("expected automatic handoff")
        };
        assert_eq!(client.first_packet.as_deref(), Some(INITIAL));
        assert_eq!(
            engine.tracker().udp_quality_snapshot().unanswered_initials,
            1
        );
        let deadline = client.retry_deadline.unwrap();
        time::pause();
        time::advance(Duration::from_secs(30)).await;
        tx.try_send(old).unwrap();
        assert!(matches!(
            client.failed_attempt(ProxyError::Rejected).await,
            Err(ProxyError::Timeout(_))
        ));
        assert!((deadline..deadline + Duration::from_millis(2)).contains(&Instant::now()));
        drop(client);
        assert!(tx.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_cooled_fake_ip_still_rejects_immediately() {
        let mut config = real_ip_config(true);
        config.dns.enable = true;
        config.dns.mode = ConfigDnsMode::FakeIp;
        config.dns.fake_ip_range = Some("198.18.0.0/24".parse().unwrap());
        let engine = Engine::new(config).unwrap();
        let state = engine.current();
        cool_backup(&state, "example.com");
        let ip = state.resolver.fake_ip_for("example.com").unwrap();
        let mut flow = video_flow();
        flow.target = Target::new(TargetHost::Ip(ip), 443).unwrap();
        let (tx, packets) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        tx.try_send(INITIAL.to_vec()).unwrap();
        let started = Instant::now();
        assert!(matches!(
            engine.handle_udp(flow, packets, replies).await,
            Err(ProxyError::Rejected)
        ));
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 1);
        assert!(tx.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn suppressed_replacement_discards_only_its_packet_and_keeps_the_idle_deadline() {
        let engine = adaptive_engine();
        let state = engine.current();
        let flow = cool_backup(&state, "example.com");
        let route = state.resolve_udp_route("backup", None, 443).unwrap();
        let meta = || {
            Some(RelayMeta {
                fallback: state.quic_session(&route, &flow),
                ..RelayMeta::default()
            })
        };
        let (tx, packets) = mpsc::channel(1);
        let (replies, _rx) = mpsc::channel(1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut client = Client {
            packets: udp::InboundPackets::Plain(packets),
            replies: udp::OutboundReplies::Plain(replies),
            first_packet: Some(INITIAL.to_vec()),
            retry_deadline: Some(deadline),
            suppressed: None,
            source: "192.0.2.2".parse().unwrap(),
        };
        let mut retry = INITIAL.to_vec();
        retry[600] ^= 1;
        tx.try_send(retry.clone()).unwrap();
        let Some(Next::Retry) = client
            .relay(&route, &flow.target, &state, meta())
            .await
            .unwrap()
        else {
            panic!("expected a replacement retry")
        };
        assert_eq!(client.first_packet.as_ref(), Some(&retry));
        assert_eq!(client.retry_deadline, Some(deadline));
        time::advance(Duration::from_secs(2)).await;
        let result = client.relay(&route, &flow.target, &state, meta()).await;
        drop(client);
        assert!(matches!(result, Err(ProxyError::Timeout(_))));
        assert_eq!(Instant::now(), deadline);
        assert!(tx.is_closed());
        assert_eq!(engine.quic_fallback_snapshot().suppressed_initials, 2);
        assert_eq!(engine.quic_fallback_snapshot().max_remaining_ms, 55_000);
    }

    #[tokio::test(start_paused = true)]
    async fn only_replacement_errors_wait_and_they_share_one_deadline() {
        let state = Engine::new(Config::default()).unwrap().current();
        let target = Target::parse_authority("127.0.0.1:443").unwrap();
        let route = state.resolve_udp_route(REJECT, None, 443).unwrap();
        for replacement in [false, true] {
            let (tx, packets) = mpsc::channel(1);
            let (replies, _rx) = mpsc::channel(1);
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut client = Client {
                packets: udp::InboundPackets::Plain(packets),
                replies: udp::OutboundReplies::Plain(replies),
                first_packet: Some(vec![1]),
                retry_deadline: replacement.then_some(deadline),
                suppressed: None,
                source: "192.0.2.2".parse().unwrap(),
            };
            tx.try_send(vec![2]).unwrap();
            let result = client.relay(&route, &target, &state, None).await;
            if !replacement {
                assert!(matches!(result, Err(ProxyError::Rejected)));
                continue;
            }
            let Some(Next::Retry) = result.unwrap() else {
                panic!("expected a replacement retry")
            };
            assert_eq!(client.first_packet.as_deref(), Some([2].as_slice()));
            time::advance(Duration::from_secs(2)).await;
            let result = client.relay(&route, &target, &state, None).await;
            drop(client);
            assert!(matches!(result, Err(ProxyError::Timeout(_))));
            assert_eq!(Instant::now(), deadline);
            assert!(tx.is_closed());
        }
    }

    #[tokio::test]
    async fn api_close_while_waiting_for_retry_releases_charged_ingress() {
        close_waiting_retry(false).await;
    }

    #[tokio::test]
    async fn suppressed_backup_keeps_the_sniffed_rule_and_channels_until_api_close() {
        close_waiting_retry(true).await;
    }

    async fn close_waiting_retry(adaptive: bool) {
        let alternative = if adaptive { "backup" } else { DIRECT };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = xudao_config::parse_mihomo(&format!(
            "mixed-port: 7890
adaptive-quic: {adaptive}
sniffer: {{enable: true, parse-pure-ip: true, sniff: {{QUIC: {{ports: [443]}}}}}}
proxies:
  - {{name: silent, type: vless, server: 127.0.0.1, port: {}, uuid: 00000000-0000-0000-0000-000000000000, udp: true}}
  - {{name: backup, type: hysteria2, server: 127.0.0.1, port: 1, password: test}}
proxy-groups:
  - {{name: outer, type: select, proxies: [auto, DIRECT]}}
  - {{name: auto, type: fallback, proxies: [silent, {alternative}]}}
rules: ['DOMAIN,example.com,outer', 'MATCH,DIRECT']", listener.local_addr().unwrap().port()
        )).unwrap().config;
        let engine = Arc::new(Engine::new(config).unwrap());
        let handler = Arc::clone(&engine).queued_udp().unwrap();
        let queues = handler.queues();
        let (tx, packets) = mpsc::channel(1);
        let (replies, mut rx) = mpsc::channel(1);
        let client = "127.0.0.1:12345".parse().unwrap();
        let flow = UdpFlow {
            client,
            target: Target::parse_authority("127.0.0.1:443").unwrap(),
            meta: ConnectionMeta {
                inbound: "tun".into(),
                inbound_port: 7893,
                source: client,
                client_remote: None,
                process: None,
            },
        };
        let relay = handler.handle_queued_udp(
            flow,
            udp::InboundPackets::Charged(packets),
            udp::OutboundReplies::Charged(replies, Arc::clone(&queues)),
            InboundType::Tun,
        );
        let events = Arc::new(QuicEvents::default());
        let _guard = tracing::subscriber::set_default(Arc::clone(&events));
        let close = async {
            for (count, gap) in [(1, 250), (2, 2000)] {
                tx.try_send(queues.try_ingress(INITIAL).unwrap()).unwrap();
                while engine.tracker().totals().0 < count * INITIAL.len() as u64 {
                    tokio::task::yield_now().await;
                }
                time::pause();
                time::advance(Duration::from_millis(gap)).await;
                time::resume();
            }
            let (mut peer, _) = listener.accept().await.unwrap();
            peer.read_to_end(&mut Vec::new()).await.unwrap();
            let id = engine.tracker().snapshot().connections[0].id;
            if adaptive {
                cool_backup(&engine.current(), "example.com");
                let quality = engine.tracker().udp_quality_snapshot();
                for count in 1..=2 {
                    let mut retry = INITIAL.to_vec();
                    retry[600] ^= count;
                    assert!(sniff::parse_quic_initial(&retry).is_none());
                    tx.try_send(queues.try_ingress(&retry).unwrap()).unwrap();
                    while engine.quic_fallback_snapshot().suppressed_initials < u64::from(count) {
                        assert!(!tx.is_closed());
                        tokio::task::yield_now().await;
                    }
                    let tracked = engine.tracker().snapshot();
                    assert_eq!(tracked.connections.len(), 1);
                    let current = &tracked.connections[0];
                    assert_eq!(current.host.as_deref(), Some("example.com"));
                    assert_eq!(current.rule.as_deref(), Some("Domain,example.com"));
                    assert_eq!(
                        current.chains().collect::<Vec<_>>(),
                        ["backup", "auto", "outer"]
                    );
                    assert_eq!(engine.tracker().udp_quality_snapshot(), quality);
                    if count == 1 {
                        engine.select_group("outer", DIRECT).unwrap();
                    }
                }
            }
            let events = events.0.lock().unwrap();
            assert_eq!(events.len(), 1);
            let event = &events[0];
            assert!(event["message"].starts_with("[udp-quic-no-reply]"));
            assert_eq!(event["target"], "127.0.0.1:443");
            assert_eq!(event["host"], "\"example.com\"");
            assert_eq!(event["transport"], "\"Vless\"");
            assert_eq!(event["inbound_type"], "\"Tun\"");
            assert_eq!(event["connection_id"], id.to_string());
            assert_eq!(event["upload_bytes"], (2 * INITIAL.len()).to_string());
            assert_eq!(event["download_bytes"], "0");
            assert_eq!(event["retry"], "true");
            let current_id = engine.tracker().snapshot().connections[0].id;
            assert!(engine.tracker().close(current_id));
            // Make cancellation and ingress ready on the same poll.
            tx.try_send(queues.try_ingress(INITIAL).unwrap()).unwrap();
        };
        time::timeout(Duration::from_secs(10), async {
            let (result, ()) = tokio::join!(relay, close);
            result.unwrap();
        })
        .await
        .unwrap();
        assert!(tx.is_closed());
        assert!(rx.recv().await.is_none());
        assert_eq!(queues.snapshot().ingress.charged_bytes, 0);
        assert_eq!(
            engine.quic_fallback_snapshot().suppressed_initials,
            if adaptive { 2 } else { 0 }
        );
        assert_eq!(engine.tracker().totals(), (2 * INITIAL.len() as u64, 0));
        assert!(engine.tracker().snapshot().connections.is_empty());
    }
}
