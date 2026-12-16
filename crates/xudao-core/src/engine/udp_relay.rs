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

pub(super) struct Client {
    pub(super) packets: udp::InboundPackets,
    pub(super) replies: udp::OutboundReplies,
    pub(super) first_packet: Option<Vec<u8>>,
    /// Only successful traffic on a new session can restart the idle timer.
    pub(super) retry_deadline: Option<Instant>,
}

impl Client {
    pub(super) async fn relay(
        self,
        route: &Route<'_>,
        target: &Target,
        state: &EngineState,
        tracked: Option<&TrackedConnection>,
    ) -> xudao_proxy::Result<Option<Self>> {
        let relay = async {
            #[cfg(target_os = "linux")]
            let path = state
                .shared
                .isolated_policy()
                .map(|policy| quality::UdpFeedback::new(policy, target, route.outbound_name));
            let setup = setup_outbound(route.outbound.connect_udp(target, &state.dialer));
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
                    tracing::debug!(%target, outbound = %route.outbound_name, %error, "UDP outbound unavailable");
                    let Some(deadline) = self.retry_deadline else {
                        return Err(error);
                    };
                    // Keep the admitted flow, never the datagram that triggered this attempt.
                    drop(self.first_packet);
                    return Self::wait_for_retry(self.packets, self.replies, deadline).await;
                }
            };
            let counters = tracked.map(|connection| UdpCounters {
                upload: connection.upload_counter(),
                download: connection.download_counter(),
            });
            let observer = route
                .udp
                .as_ref()
                .map(|feedback| feedback as &dyn udp::UdpObserver);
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
                    Ok(udp::RelayExit::Stalled { .. }) => Err(ProxyError::Timeout(
                        "unanswered QUIC Initials [udp-quic-no-reply]".into(),
                    )),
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
            tracing::debug!(%target, outbound = %route.outbound_name, "[udp-quic-no-reply] retired silent UDP session, waiting for a client retry");
            Self::wait_for_retry(packets, replies, idle_deadline).await
        };
        let Some(connection) = tracked else {
            return relay.await;
        };
        tokio::select! {
            biased;
            _ = connection.closed() => {
                tracing::debug!(%target, outbound = %route.outbound_name, "UDP flow closed through the API");
                Ok(None)
            }
            result = relay => result,
        }
    }

    async fn wait_for_retry(
        mut packets: udp::InboundPackets,
        replies: udp::OutboundReplies,
        idle_deadline: Instant,
    ) -> xudao_proxy::Result<Option<Self>> {
        let packet = tokio::select! {
            biased;
            _ = replies.closed() => return Ok(None),
            _ = tokio::time::sleep_until(idle_deadline) => return Err(idle_error()),
            packet = packets.recv() => packet,
        };
        Ok(packet.map(|packet| Self {
            packets,
            replies,
            first_packet: Some(packet),
            retry_deadline: Some(idle_deadline),
        }))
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
    use udp::UdpObserver;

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
        const INITIAL: &[u8] =
            include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = xudao_config::parse_mihomo(&format!(
            "mixed-port: 7890
proxies:
  - {{name: silent, type: vless, server: 127.0.0.1, port: {}, uuid: 00000000-0000-0000-0000-000000000000, udp: true}}
proxy-groups:
  - {{name: auto, type: fallback, proxies: [silent, DIRECT]}}
rules: ['MATCH,auto']", listener.local_addr().unwrap().port()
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
        let close = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            for (count, gap) in [(1, 250), (2, 2000)] {
                tx.try_send(queues.try_ingress(INITIAL).unwrap()).unwrap();
                while engine.tracker().totals().0 < count * INITIAL.len() as u64 {
                    tokio::task::yield_now().await;
                }
                time::pause();
                time::advance(Duration::from_millis(gap)).await;
                time::resume();
            }
            peer.read_to_end(&mut Vec::new()).await.unwrap();
            let id = engine.tracker().snapshot().connections[0].id;
            assert!(engine.tracker().close(id));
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
        assert_eq!(engine.tracker().totals(), (2 * INITIAL.len() as u64, 0));
        assert!(engine.tracker().snapshot().connections.is_empty());
    }
}
