use super::*;
use crate::tracker::TrackedConnection;

/// The first automatic group is the only part of the admitted route that
/// can change on a QUIC retry. Keep the outer selectors in the tracked chain.
pub(super) struct RetryRoute<'a> {
    state: &'a EngineState,
    root: &'a str,
    selected: Option<Arc<Selections>>,
    rule: Option<String>,
}

impl<'a> RetryRoute<'a> {
    pub(super) fn capture(state: &'a EngineState, route: &Route<'_>) -> Option<Self> {
        route.udp.as_ref()?;
        let (root, _) = state.groups.get_key_value(route.groups.first()?)?;
        Some(Self {
            state,
            root,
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
            state.resolve_udp_route(self.root, None, port)?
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
        let mut route = state.resolve_udp_route(name, None, port)?;
        if prefix.len() + route.groups.len() > 16 + implicit {
            return None;
        }
        // Never send the captured traffic through a newly selected inner leaf.
        for name in &route.groups {
            let group = state.groups.get(name)?;
            if group.kind == GroupKind::Select
                && current.member(name, group) != admitted.member(name, group)
            {
                return None;
            }
        }
        prefix.append(&mut route.groups);
        route.groups = prefix;
        Some(route)
    }
}

/// Admission can retain a sniffed host even when the tracker is at capacity.
#[derive(Default)]
pub(super) struct RelayMeta<'a> {
    pub(super) fallback: Option<quic_fallback::Session<'a>>,
    pub(super) host: Option<&'a str>,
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

pub(super) struct Client {
    pub(super) packets: udp::InboundPackets,
    pub(super) replies: udp::OutboundReplies,
    pub(super) first_packet: Option<Vec<u8>>,
    /// Only successful traffic on a new session can restart the idle timer.
    pub(super) retry_deadline: Option<Instant>,
}

impl Client {
    pub(super) async fn relay(
        mut self,
        route: &Route<'_>,
        target: &Target,
        state: &EngineState,
        meta: Option<RelayMeta<'_>>,
    ) -> xudao_proxy::Result<Option<Self>> {
        let mut meta = meta.unwrap_or_default();
        let tracked = meta.tracked;
        let relay = async {
            if let Some(session) = meta.fallback.take() {
                let Some(packet) = self.read_first().await? else {
                    return Ok(None);
                };
                meta.fallback = match session.admit(packet) {
                    Ok(session) => session,
                    Err(error) => return self.failed_attempt(error).await,
                };
            }
            #[cfg(target_os = "linux")]
            let path = state
                .shared
                .isolated_policy()
                .map(|policy| quality::UdpFeedback::new(policy, target, route.outbound_name));
            // One allocation per setup keeps the large dial future off the relay
            // state machine; it is dropped as soon as setup settles or cancels.
            let setup = setup_outbound(Box::pin(route.outbound.connect_udp(target, &state.dialer)));
            let result = match self.retry_deadline {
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
            let exit = udp::run_queued_observed(
                session,
                self.packets,
                self.replies,
                udp::UDP_IDLE_TIMEOUT,
                counters,
                self.first_packet,
                observer,
            )
            .await;
            #[cfg(target_os = "linux")]
            if let Some(path) = path {
                // A policy stall ends this flow. Never hand its channels to a retry.
                return match exit {
                    Ok(udp::RelayExit::Closed) => Ok(None),
                    Ok(udp::RelayExit::Stalled { .. }) => {
                        Err(ProxyError::Timeout(ISOLATED_NO_REPLY.into()))
                    }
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
            let udp::RelayExit::Stalled {
                packets,
                replies,
                idle_deadline,
            } = exit?
            else {
                return Ok(None);
            };
            Self::wait_for_retry(packets, replies, idle_deadline).await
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

    /// Sniffing or a retry may already own the next datagram. Keep it for the
    /// relay and never restart the idle budget between outbound attempts.
    async fn read_first(&mut self) -> xudao_proxy::Result<Option<&[u8]>> {
        let deadline = self
            .retry_deadline
            .unwrap_or_else(|| Instant::now() + udp::UDP_IDLE_TIMEOUT);
        self.first_packet = tokio::select! {
            biased;
            _ = self.replies.closed() => return Ok(None),
            _ = tokio::time::sleep_until(deadline) => return Err(idle_error()),
            packet = async {
                match self.first_packet.take() {
                    Some(packet) => Some(packet),
                    None => self.packets.recv().await,
                }
            } => packet,
        };
        Ok(self.first_packet.as_deref())
    }

    async fn failed_attempt(self, error: ProxyError) -> xudao_proxy::Result<Option<Self>> {
        let Some(deadline) = self.retry_deadline else {
            return Err(error);
        };
        // The next datagram may lack the original SNI. Keep the admitted rule
        // and channels across failed or suppressed replacements without replay.
        drop(self.first_packet);
        Self::wait_for_retry(self.packets, self.replies, deadline).await
    }

    async fn wait_for_retry(
        packets: udp::InboundPackets,
        replies: udp::OutboundReplies,
        idle_deadline: Instant,
    ) -> xudao_proxy::Result<Option<Self>> {
        let mut client = Self {
            packets,
            replies,
            first_packet: None,
            retry_deadline: Some(idle_deadline),
        };
        Ok(client.read_first().await?.is_some().then_some(client))
    }
}

fn idle_error() -> ProxyError {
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

    fn adaptive_engine() -> Engine {
        let config = xudao_config::parse_mihomo(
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
        .config;
        Engine::new(config).unwrap()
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
        };
        tx.try_send(vec![1]).unwrap();
        assert_eq!(client.read_first().await.unwrap(), Some(INITIAL));
        assert_eq!(client.first_packet.take().unwrap(), INITIAL);
        assert_eq!(client.packets.recv().await, Some(vec![1]));
        client.first_packet = Some(INITIAL.to_vec());
        client.retry_deadline = Some(Instant::now());
        assert!(matches!(
            client.read_first().await,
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
            let result = Client::wait_for_retry(
                udp::InboundPackets::Plain(packets),
                udp::OutboundReplies::Plain(replies),
                started + Duration::from_secs(5),
            )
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

    fn cool_backup(state: &EngineState) -> domain::FlowTarget {
        let flow = state
            .lookup_target(Target::parse_authority("example.com:443").unwrap())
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

    #[tokio::test(start_paused = true)]
    async fn suppressed_replacement_discards_only_its_packet_and_keeps_the_idle_deadline() {
        let engine = adaptive_engine();
        let state = engine.current();
        let flow = cool_backup(&state);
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
        let client = Client {
            packets: udp::InboundPackets::Plain(packets),
            replies: udp::OutboundReplies::Plain(replies),
            first_packet: Some(INITIAL.to_vec()),
            retry_deadline: Some(deadline),
        };
        let mut retry = INITIAL.to_vec();
        retry[600] ^= 1;
        tx.try_send(retry.clone()).unwrap();
        let next = client
            .relay(&route, &flow.target, &state, meta())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.first_packet.as_ref(), Some(&retry));
        assert_eq!(next.retry_deadline, Some(deadline));
        time::advance(Duration::from_secs(2)).await;
        let result = next.relay(&route, &flow.target, &state, meta()).await;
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
            let client = Client {
                packets: udp::InboundPackets::Plain(packets),
                replies: udp::OutboundReplies::Plain(replies),
                first_packet: Some(vec![1]),
                retry_deadline: replacement.then_some(deadline),
            };
            tx.try_send(vec![2]).unwrap();
            let result = client.relay(&route, &target, &state, None).await;
            if !replacement {
                assert!(matches!(result, Err(ProxyError::Rejected)));
                continue;
            }
            let next = result.unwrap().unwrap();
            assert_eq!(next.first_packet.as_deref(), Some([2].as_slice()));
            time::advance(Duration::from_secs(2)).await;
            let result = next.relay(&route, &target, &state, None).await;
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
                cool_backup(&engine.current());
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
