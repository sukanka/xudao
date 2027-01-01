//! Local SOCKS5 UDP relay (RFC 1928 `UDP ASSOCIATE`).
//!
//! A SOCKS-enabled inbound shares one UDP socket bound to the TCP listener's
//! address. The relay demultiplexes client datagrams to associations by client
//! source address, and each association demultiplexes by destination into
//! per-target [`UdpFlow`] sessions handled by the engine.
//!
//! The relay removes the SOCKS envelope before queuing the payload. Rule
//! evaluation and fake-IP mapping stay in the engine's normal UDP path.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::address::{decode_socks_addr, encode_socks_addr};
use crate::error::{ProxyError, Result};
use crate::inbound::{ConnectionMeta, IngressMetadata, TrafficHandler};
use crate::target::Target;
use crate::udp::{MAX_UDP_DATAGRAM, UDP_CHANNEL_CAPACITY, UdpFlow};

/// Maximum number of destination flows tracked by one association.
///
/// Each flow owns a `UdpFlow` session and two bounded channels, so the bound
/// keeps per-association memory predictable. Datagrams for new destinations are
/// dropped once the table is full.
pub const MAX_UDP_FLOWS_PER_ASSOCIATION: usize = 64;

/// Maximum number of client endpoints one association records as admitted.
///
/// The record keeps an endpoint that an association already serves from being
/// re-matched when another port-less registration appears. It reuses the flow
/// bound so a client cannot grow relay state without limit; the whole record is
/// dropped with its association.
const MAX_OWNED_ENDPOINTS: usize = MAX_UDP_FLOWS_PER_ASSOCIATION;

/// Capacity of the relay-to-association datagram queue.
const RELAY_QUEUE_CAPACITY: usize = 64;

/// Capacity of the association event queue (reply activity and flow closes).
const ASSOCIATION_EVENT_CAPACITY: usize = 128;

/// Upper bound for queueing a relay registration or awaiting its acknowledgement.
const RELAY_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Lookup key used by the shared relay to find the association that owns a
/// client UDP source address.
#[derive(Debug)]
enum ClientKey {
    /// Match any port from this client IP.
    AnyPort(IpAddr),
    /// Match this exact source address.
    Exact(SocketAddr),
}

impl ClientKey {
    fn ip(&self) -> IpAddr {
        match self {
            Self::AnyPort(ip) => *ip,
            Self::Exact(address) => address.ip(),
        }
    }
}

/// A decoded datagram received by the shared relay for one association.
struct ClientDatagram {
    source: SocketAddr,
    decoded: Result<(Target, Vec<u8>)>,
}

struct RelayEntry {
    key: ClientKey,
    datagrams: mpsc::Sender<ClientDatagram>,
    /// Authenticated registration: it keeps the original sole-candidate rule
    /// and never records admitted endpoints.
    protected: bool,
    /// Endpoints this association admitted, in admission order.
    owned: Vec<SocketAddr>,
}

impl RelayEntry {
    /// Record one admitted endpoint, ignoring duplicates and overflow.
    fn own(&mut self, address: SocketAddr) {
        if self.owned.len() < MAX_OWNED_ENDPOINTS && !self.owned.contains(&address) {
            self.owned.push(address);
        }
    }

    fn owns(&self, address: SocketAddr) -> bool {
        self.owned.contains(&address)
    }
}

enum RelayCommand {
    Register {
        id: u64,
        key: ClientKey,
        protected: bool,
        datagrams: mpsc::Sender<ClientDatagram>,
        registered: oneshot::Sender<()>,
    },
    /// Record an endpoint the association admitted.
    Own {
        id: u64,
        address: SocketAddr,
    },
    /// Replace a wildcard key with the first admitted client endpoint.
    Pin {
        id: u64,
        address: SocketAddr,
    },
    Unregister {
        id: u64,
    },
}

enum RelayEvent {
    Command(Option<RelayCommand>),
    ReapClosed,
    Datagram(io::Result<(usize, SocketAddr)>),
}

/// The shared per-inbound UDP relay.
///
/// One socket receives every client datagram for the inbound. Client source
/// addresses are matched against registered associations; datagrams that do not
/// belong to an association are dropped.
pub(crate) struct Relay {
    socket: Arc<UdpSocket>,
    commands: mpsc::Receiver<RelayCommand>,
    reap_closed: Arc<Notify>,
    entries: HashMap<u64, RelayEntry>,
    by_ip: HashMap<IpAddr, Vec<u64>>,
    buffer: Vec<u8>,
}

/// Cloneable control handle for the shared relay.
#[derive(Clone)]
pub(crate) struct RelayHandle {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    commands: mpsc::Sender<RelayCommand>,
    reap_closed: Arc<Notify>,
    next_id: Arc<AtomicU64>,
}

impl Relay {
    /// Create the relay and its control handle.
    pub(crate) fn new(socket: UdpSocket) -> Result<(Self, RelayHandle)> {
        let local_addr = socket.local_addr()?;
        let socket = Arc::new(socket);
        let (commands, command_rx) = mpsc::channel(RELAY_QUEUE_CAPACITY);
        let reap_closed = Arc::new(Notify::new());
        let next_id = Arc::new(AtomicU64::new(1));
        let handle = RelayHandle {
            socket: Arc::clone(&socket),
            local_addr,
            commands,
            reap_closed: Arc::clone(&reap_closed),
            next_id: Arc::clone(&next_id),
        };
        let relay = Self {
            socket,
            commands: command_rx,
            reap_closed,
            entries: HashMap::new(),
            by_ip: HashMap::new(),
            buffer: vec![0u8; MAX_UDP_DATAGRAM],
        };
        Ok((relay, handle))
    }

    /// Run the receive loop until every [`RelayHandle`] is gone.
    pub(crate) async fn run(mut self) -> Result<()> {
        // Keep the overflow waiter registered across datagrams.
        let reap = Arc::clone(&self.reap_closed).notified_owned();
        tokio::pin!(reap);
        loop {
            let event = {
                let command = self.commands.recv();
                tokio::pin!(command);
                let received = self.socket.recv_from(&mut self.buffer);
                tokio::pin!(received);
                tokio::select! {
                    command = &mut command => RelayEvent::Command(command),
                    _ = &mut reap => RelayEvent::ReapClosed,
                    received = &mut received => RelayEvent::Datagram(received),
                }
            };

            match event {
                RelayEvent::Command(Some(RelayCommand::Register {
                    id,
                    key,
                    protected,
                    datagrams,
                    registered,
                })) => self.register(id, key, protected, datagrams, registered),
                RelayEvent::Command(Some(RelayCommand::Own { id, address })) => {
                    if let Some(entry) = self.entries.get_mut(&id)
                        && matches!(entry.key, ClientKey::AnyPort(_))
                        && !entry.protected
                    {
                        entry.own(address);
                    }
                }
                RelayEvent::Command(Some(RelayCommand::Unregister { id })) => {
                    self.unregister(id);
                }
                RelayEvent::Command(Some(RelayCommand::Pin { id, address })) => {
                    if let Some(entry) = self.entries.get_mut(&id)
                        && matches!(entry.key, ClientKey::AnyPort(_))
                    {
                        entry.key = ClientKey::Exact(address);
                    }
                }
                RelayEvent::Command(None) => return Ok(()),
                RelayEvent::ReapClosed => {
                    reap.set(Arc::clone(&self.reap_closed).notified_owned());
                    self.entries.retain(|_, entry| !entry.datagrams.is_closed());
                    self.by_ip.retain(|_, ids| {
                        ids.retain(|id| self.entries.contains_key(id));
                        !ids.is_empty()
                    });
                }
                RelayEvent::Datagram(Ok((length, source))) => {
                    if length > MAX_UDP_DATAGRAM {
                        tracing::debug!(
                            %source,
                            length,
                            "SOCKS5 UDP datagram exceeds the maximum size; dropping"
                        );
                        continue;
                    }
                    self.dispatch(source, length);
                }
                RelayEvent::Datagram(Err(error)) => {
                    tracing::warn!(%error, "SOCKS5 UDP relay receive failed");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn register(
        &mut self,
        id: u64,
        key: ClientKey,
        protected: bool,
        datagrams: mpsc::Sender<ClientDatagram>,
        registered: oneshot::Sender<()>,
    ) {
        if datagrams.is_closed() {
            return;
        }
        let ip = key.ip();
        self.entries.insert(
            id,
            RelayEntry {
                key,
                datagrams,
                protected,
                owned: Vec::new(),
            },
        );
        self.by_ip.entry(ip).or_default().push(id);
        if registered.send(()).is_err() {
            self.unregister(id);
        }
    }

    fn unregister(&mut self, id: u64) {
        let Some(entry) = self.entries.remove(&id) else {
            return;
        };
        let ip = entry.key.ip();
        if let Some(ids) = self.by_ip.get_mut(&ip) {
            ids.retain(|existing| *existing != id);
            if ids.is_empty() {
                self.by_ip.remove(&ip);
            }
        }
    }

    /// Find the association that owns `source`.
    ///
    /// A live exact registration wins regardless of registration order. An
    /// endpoint an unauthenticated port-less registration already admitted stays
    /// with that registration while it is live, so another control cannot take
    /// over traffic that already works or disturb it when it opens and closes.
    /// Everything else keeps the original rule: the sole port-less registration
    /// serves the client IP, and several candidates without an admitted owner
    /// stay unresolved and are dropped rather than guessed. While an
    /// authenticated port-less registration is live, ownership never decides
    /// selection, so guarded identity keeps the original sole-candidate rule.
    fn match_association(&self, source: SocketAddr) -> Option<u64> {
        let ids = self.by_ip.get(&source.ip())?;
        let mut portless = 0usize;
        let mut sole = None;
        let mut guarded = 0usize;
        let mut owner = None;
        let mut owners = 0usize;
        for id in ids {
            let entry = self
                .entries
                .get(id)
                .filter(|entry| !entry.datagrams.is_closed());
            let Some(entry) = entry else { continue };
            match &entry.key {
                ClientKey::Exact(address) if *address == source => return Some(*id),
                ClientKey::AnyPort(_) => {}
                _ => continue,
            }
            portless += 1;
            sole = Some(*id);
            if entry.protected {
                guarded += 1;
            } else if entry.owns(source) {
                owner = Some(*id);
                owners += 1;
            }
        }
        if guarded == 0 && owners == 1 {
            return owner;
        }
        if portless == 1 {
            return sole;
        }
        if portless > 1 {
            tracing::debug!(
                %source,
                "SOCKS5 UDP datagram matches multiple port-less associations; dropping"
            );
        }
        None
    }

    fn dispatch(&mut self, source: SocketAddr, length: usize) {
        let Some(id) = self.match_association(source) else {
            return;
        };
        let Some(entry) = self.entries.get(&id) else {
            return;
        };
        // Copy only the payload after reserving a slot. Queue parse failures too
        // so the association keeps its source checks and overload behavior.
        let outcome = entry.datagrams.try_reserve().map(|slot| {
            let decoded = parse_datagram(&self.buffer[..length])
                .map(|(target, payload)| (target, payload.to_vec()));
            slot.send(ClientDatagram { source, decoded });
        });
        match outcome {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::debug!(
                    %source,
                    "SOCKS5 UDP association queue is full; dropping datagram"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => self.unregister(id),
        }
    }
}

impl RelayHandle {
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }

    /// Promote a port-less registration to the first admitted client endpoint.
    ///
    /// Returns false only when the bounded command queue is full; the caller
    /// retries on the next admitted datagram.
    fn pin(&self, id: u64, address: SocketAddr) -> bool {
        self.commands
            .try_send(RelayCommand::Pin { id, address })
            .is_ok()
    }

    /// Record a client endpoint this association admitted.
    ///
    /// Returns false only when the bounded command queue is full; the caller
    /// retries on the next admitted datagram.
    fn own(&self, id: u64, address: SocketAddr) -> bool {
        self.commands
            .try_send(RelayCommand::Own { id, address })
            .is_ok()
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn register(self, key: ClientKey, protected: bool) -> Result<Registration> {
        let id = self.next_id();
        let (datagrams, receiver) = mpsc::channel(RELAY_QUEUE_CAPACITY);
        let (registered, ack) = oneshot::channel();
        timeout(
            RELAY_COMMAND_TIMEOUT,
            self.commands.send(RelayCommand::Register {
                id,
                key,
                protected,
                datagrams,
                registered,
            }),
        )
        .await
        .map_err(|_| ProxyError::Timeout("SOCKS5 UDP relay registration timed out".to_string()))?
        .map_err(|_| ProxyError::Unsupported("SOCKS5 UDP relay is not running".to_string()))?;
        // Cancellation can win even after the relay successfully sends its ack.
        // Own cleanup before polling the ack, through the reply and control loop.
        let registration = Registration {
            relay: self,
            id,
            datagrams: receiver,
            pin_endpoint: false,
            protected,
        };
        timeout(RELAY_COMMAND_TIMEOUT, ack)
            .await
            .map_err(|_| {
                ProxyError::Timeout("SOCKS5 UDP relay registration timed out".to_string())
            })?
            .map_err(|_| {
                ProxyError::Unsupported("SOCKS5 UDP relay stopped during registration".to_string())
            })?;
        Ok(registration)
    }

    pub(crate) async fn associate(
        self,
        control: &mut (impl AsyncWrite + Unpin),
        source: IpAddr,
        port: u16,
        local: Option<SocketAddr>,
        protected: bool,
    ) -> Result<Registration> {
        // Only trust the declared port. The IP must belong to the TCP peer.
        let key = if port == 0 {
            ClientKey::AnyPort(source)
        } else {
            ClientKey::Exact(SocketAddr::new(source, port))
        };
        let mut registration = match self.register(key, protected).await {
            Ok(registration) => registration,
            Err(error) => {
                write_reply_code(control, 0x01).await;
                return Err(error);
            }
        };
        // A protected port-less association follows RFC 1928's destination
        // convention, so it follows only the first valid admitted client UDP
        // endpoint instead of every host port that shares the IP. The relay
        // key is promoted to that exact source; this is source registration,
        // not a stronger UDP identity claim.
        registration.pin_endpoint = protected && port == 0;
        let mut bound = registration.relay.local_addr();
        if bound.ip().is_unspecified()
            && let Some(local) = local
        {
            bound = SocketAddr::new(local.ip(), bound.port());
        }
        write_udp_associate_reply(control, bound).await?;
        Ok(registration)
    }
}

/// Parse one SOCKS5 UDP datagram: `RSV(2) FRAG(1) ATYP(1) ADDR PORT PAYLOAD`.
///
/// Fragment support is intentionally absent: RFC 1928 permits a server to drop
/// fragments, and reassembly would require unbounded state.
fn parse_datagram(datagram: &[u8]) -> Result<(Target, &[u8])> {
    if datagram.len() > MAX_UDP_DATAGRAM {
        return Err(ProxyError::Protocol(format!(
            "SOCKS5 UDP datagram is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
            datagram.len()
        )));
    }
    if datagram.len() < 4 {
        return Err(ProxyError::Protocol(
            "truncated SOCKS5 UDP header".to_string(),
        ));
    }
    if datagram[0] != 0 || datagram[1] != 0 {
        return Err(ProxyError::Protocol(
            "invalid SOCKS5 UDP reserved bytes".to_string(),
        ));
    }
    if datagram[2] != 0 {
        return Err(ProxyError::Unsupported(
            "fragmented SOCKS5 UDP datagrams are not supported".to_string(),
        ));
    }
    let (target, consumed) = decode_socks_addr(&datagram[3..])?;
    let start = 3 + consumed;
    Ok((target, &datagram[start..]))
}

/// Encode one SOCKS5 UDP datagram with the destination as its source header.
fn encode_datagram(target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
    let mut datagram = Vec::with_capacity(3 + 1 + 255 + 2 + payload.len());
    datagram.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_socks_addr(target, &mut datagram)?;
    datagram.extend_from_slice(payload);
    if datagram.len() > MAX_UDP_DATAGRAM {
        return Err(ProxyError::Protocol(format!(
            "SOCKS5 UDP datagram is {} bytes, maximum is {MAX_UDP_DATAGRAM}",
            datagram.len()
        )));
    }
    Ok(datagram)
}

/// Owns the relay entry from the queued request through control stream teardown.
pub(crate) struct Registration {
    relay: RelayHandle,
    id: u64,
    datagrams: mpsc::Receiver<ClientDatagram>,
    pin_endpoint: bool,
    /// Authenticated association: it never records admitted endpoint ownership.
    protected: bool,
}

impl Registration {
    pub(crate) async fn serve(
        mut self,
        control: TcpStream,
        meta: ConnectionMeta,
        handler: Arc<dyn TrafficHandler>,
        idle: Duration,
        ingress: IngressMetadata,
    ) -> Result<()> {
        let id = self.id;
        let relay = self.relay.clone();
        let pin_endpoint = self.pin_endpoint;
        let protected = self.protected;
        Association::new(
            relay,
            control,
            meta,
            handler,
            idle,
            id,
            pin_endpoint,
            protected,
            ingress,
        )
        .run(&mut self.datagrams)
        .await
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.datagrams.close();
        let command = RelayCommand::Unregister { id: self.id };
        if let Err(mpsc::error::TrySendError::Full(_)) = self.relay.commands.try_send(command) {
            // A full queue must not block teardown or strand a port-less entry.
            // One wakeup covers all receivers closed during the backlog.
            self.relay.reap_closed.notify_one();
        }
    }
}

async fn write_udp_associate_reply(
    control: &mut (impl AsyncWrite + Unpin),
    address: SocketAddr,
) -> Result<()> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    encode_socket_addr(address, &mut reply);
    control.write_all(&reply).await?;
    Ok(())
}

async fn write_reply_code(control: &mut (impl AsyncWrite + Unpin), code: u8) {
    let _ = control
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
}

fn encode_socket_addr(address: SocketAddr, out: &mut Vec<u8>) {
    match address {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}

enum AssociationEvent {
    /// A reply was forwarded to the client.
    Activity,
    /// The flow with this id ended.
    Closed(u64),
}

enum AssociationLoopEvent {
    Datagram(Option<ClientDatagram>),
    Event(Option<AssociationEvent>),
    Control(io::Result<usize>),
    Idle,
}

struct Association {
    relay: RelayHandle,
    id: u64,
    control: TcpStream,
    handler: Arc<dyn TrafficHandler>,
    socket: Arc<UdpSocket>,
    meta: ConnectionMeta,
    ingress: IngressMetadata,
    events_tx: mpsc::Sender<AssociationEvent>,
    events_rx: mpsc::Receiver<AssociationEvent>,
    flows: FlowTable,
    next_flow_id: u64,
    idle: Duration,
    idle_deadline: Instant,
    /// Protected port-less associations follow only the first valid admitted
    /// client endpoint; the relay key is promoted to that exact source.
    pin_endpoint: bool,
    /// Authenticated association: it never records admitted endpoint ownership.
    protected: bool,
    pinned_endpoint: Option<SocketAddr>,
    promoted: bool,
    /// Endpoints already reported as admitted, bounded by `MAX_OWNED_ENDPOINTS`.
    owned: Vec<SocketAddr>,
}

impl Association {
    #[allow(clippy::too_many_arguments)]
    fn new(
        relay: RelayHandle,
        control: TcpStream,
        meta: ConnectionMeta,
        handler: Arc<dyn TrafficHandler>,
        idle: Duration,
        id: u64,
        pin_endpoint: bool,
        protected: bool,
        ingress: IngressMetadata,
    ) -> Self {
        let socket = relay.socket();
        let (events_tx, events_rx) = mpsc::channel(ASSOCIATION_EVENT_CAPACITY);
        Self {
            relay,
            id,
            control,
            handler,
            socket,
            meta,
            ingress,
            events_tx,
            events_rx,
            flows: FlowTable::default(),
            next_flow_id: 1,
            idle,
            idle_deadline: Instant::now() + idle,
            pin_endpoint,
            protected,
            pinned_endpoint: None,
            promoted: false,
            owned: Vec::new(),
        }
    }

    async fn run(mut self, datagrams: &mut mpsc::Receiver<ClientDatagram>) -> Result<()> {
        let mut control_buffer = [0u8; 1];
        loop {
            let idle_timer = sleep_until(self.idle_deadline);
            tokio::pin!(idle_timer);
            let event = {
                let datagram = datagrams.recv();
                tokio::pin!(datagram);
                let association_event = self.events_rx.recv();
                tokio::pin!(association_event);
                let control = self.control.read(&mut control_buffer);
                tokio::pin!(control);
                tokio::select! {
                    datagram = &mut datagram => AssociationLoopEvent::Datagram(datagram),
                    event = &mut association_event => AssociationLoopEvent::Event(event),
                    read = &mut control => AssociationLoopEvent::Control(read),
                    _ = &mut idle_timer => AssociationLoopEvent::Idle,
                }
            };

            match event {
                AssociationLoopEvent::Datagram(Some(datagram)) => {
                    if self.handle_datagram(datagram) {
                        self.touch();
                    }
                }
                AssociationLoopEvent::Datagram(None) => {
                    return Ok(());
                }
                AssociationLoopEvent::Event(Some(AssociationEvent::Activity)) => self.touch(),
                AssociationLoopEvent::Event(Some(AssociationEvent::Closed(id))) => {
                    self.flows.remove_by_id(id);
                }
                AssociationLoopEvent::Event(None) => {}
                AssociationLoopEvent::Control(Ok(0)) => return Ok(()),
                AssociationLoopEvent::Control(Ok(_)) => self.touch(),
                AssociationLoopEvent::Control(Err(error)) => {
                    return Err(ProxyError::Io(error));
                }
                AssociationLoopEvent::Idle => {
                    return Err(ProxyError::Timeout(format!(
                        "SOCKS5 UDP association idle for {}s",
                        self.idle.as_secs()
                    )));
                }
            }
        }
    }

    fn touch(&mut self) {
        self.idle_deadline = Instant::now() + self.idle;
    }

    /// Forward one client datagram, returning whether it was admitted.
    ///
    /// Only an admitted datagram may claim the protected endpoint or extend
    /// the association deadline; malformed and dropped traffic does neither.
    fn handle_datagram(&mut self, datagram: ClientDatagram) -> bool {
        if self.pin_endpoint
            && let Some(pinned) = self.pinned_endpoint
            && pinned != datagram.source
        {
            tracing::debug!(
                source = %datagram.source,
                "dropping SOCKS5 UDP datagram from a different client endpoint"
            );
            return false;
        }
        let (target, mut payload) = match datagram.decoded {
            Ok(parsed) => parsed,
            Err(error) => {
                tracing::debug!(
                    %error,
                    source = %datagram.source,
                    "dropping malformed SOCKS5 UDP datagram"
                );
                return false;
            }
        };
        let key = (target, datagram.source);
        if let Some(entry) = self.flows.get(&key) {
            match entry.packets.try_send(payload) {
                Ok(()) => {
                    self.admit(datagram.source);
                    return true;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::debug!(
                        target = %key.0,
                        client = %datagram.source,
                        "SOCKS5 UDP flow queue is full; dropping datagram"
                    );
                    return false;
                }
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    self.flows.remove(&key);
                    payload = packet;
                }
            }
        }

        if self.flows.len() >= MAX_UDP_FLOWS_PER_ASSOCIATION {
            self.flows.retain_alive();
            if self.flows.len() >= MAX_UDP_FLOWS_PER_ASSOCIATION {
                tracing::debug!(
                    target = %key.0,
                    client = %datagram.source,
                    max = MAX_UDP_FLOWS_PER_ASSOCIATION,
                    "SOCKS5 UDP association flow limit reached; dropping datagram"
                );
                return false;
            }
        }

        let entry = self.spawn_flow(key.0.clone(), datagram.source);
        let admitted = match entry.packets.try_send(payload) {
            Ok(()) => true,
            Err(error) => {
                tracing::debug!(
                    %error,
                    client = %datagram.source,
                    "failed to queue the first SOCKS5 UDP datagram for a new flow"
                );
                false
            }
        };
        if admitted {
            self.admit(datagram.source);
        }
        self.flows.insert(key, entry);
        admitted
    }

    fn admit(&mut self, source: SocketAddr) {
        if self.pin_endpoint {
            if self.pinned_endpoint.is_none() {
                self.pinned_endpoint = Some(source);
            }
            if !self.promoted {
                self.promoted = self.relay.pin(self.id, source);
            }
            // Guarded identity promotes one endpoint through `Pin`; it never
            // records admitted ownership.
            return;
        }
        self.own(source);
    }

    /// Report an admitted endpoint so another registration cannot take it over.
    fn own(&mut self, source: SocketAddr) {
        if self.protected || self.owned.len() >= MAX_OWNED_ENDPOINTS || self.owned.contains(&source)
        {
            return;
        }
        if self.relay.own(self.id, source) {
            self.owned.push(source);
        }
    }

    fn spawn_flow(&mut self, target: Target, client: SocketAddr) -> FlowEntry {
        let id = self.next_flow_id;
        self.next_flow_id = self.next_flow_id.wrapping_add(1);
        let (packets, packets_rx) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        let (replies, mut replies_rx) = mpsc::channel::<Vec<u8>>(UDP_CHANNEL_CAPACITY);
        let flow = UdpFlow {
            target: target.clone(),
            client,
            meta: ConnectionMeta {
                source: client,
                client_remote: None,
                process: None,
                ..self.meta.clone()
            },
        };
        let handler = Arc::clone(&self.handler);
        let ingress = self.ingress.clone();
        let socket = Arc::clone(&self.socket);
        let events = self.events_tx.clone();
        let reply_target = target.clone();
        let task = tokio::spawn(async move {
            let forward = async {
                while let Some(payload) = replies_rx.recv().await {
                    match encode_datagram(&reply_target, &payload) {
                        Ok(datagram) => {
                            if let Err(error) = socket.send_to(&datagram, client).await {
                                tracing::debug!(
                                    %error,
                                    client = %client,
                                    target = %reply_target,
                                    "failed to send a SOCKS5 UDP reply"
                                );
                            }
                        }
                        Err(error) => {
                            tracing::debug!(
                                %error,
                                target = %reply_target,
                                "dropping an oversized SOCKS5 UDP reply"
                            );
                        }
                    }
                    let _ = events.try_send(AssociationEvent::Activity);
                }
            };
            let handled = handler.handle_udp_with_ingress(flow, packets_rx, replies, ingress);
            let (handled, ()) = tokio::join!(handled, forward);
            if let Err(error) = handled {
                tracing::debug!(
                    %error,
                    %client,
                    target = %reply_target,
                    "SOCKS5 UDP flow ended with an error"
                );
            }
            let _ = events.send(AssociationEvent::Closed(id)).await;
        });
        FlowEntry { id, packets, task }
    }
}

struct FlowEntry {
    id: u64,
    packets: mpsc::Sender<Vec<u8>>,
    task: JoinHandle<()>,
}

/// Per-association destination flows.
///
/// Dropping the table aborts the flow tasks, which closes outbound sessions
/// when the control connection ends or the association goes idle.
#[derive(Default)]
struct FlowTable {
    entries: HashMap<(Target, SocketAddr), FlowEntry>,
}

impl FlowTable {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&self, key: &(Target, SocketAddr)) -> Option<&FlowEntry> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: (Target, SocketAddr), entry: FlowEntry) {
        self.entries.insert(key, entry);
    }

    fn remove(&mut self, key: &(Target, SocketAddr)) {
        self.entries.remove(key);
    }

    fn remove_by_id(&mut self, id: u64) {
        self.entries.retain(|_, entry| entry.id != id);
    }

    /// Drop entries whose engine session has already ended.
    fn retain_alive(&mut self) {
        self.entries.retain(|_, entry| !entry.packets.is_closed());
    }
}

impl Drop for FlowTable {
    fn drop(&mut self) {
        for entry in self.entries.values() {
            entry.task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::target::TargetHost;

    impl Relay {
        // Let the test decide exactly when the relay acknowledges the request.
        pub(crate) async fn pending_registration(&mut self) -> impl FnOnce() -> bool + '_ {
            let Some(RelayCommand::Register {
                id,
                key,
                protected,
                datagrams,
                registered,
            }) = self.commands.recv().await
            else {
                panic!("expected a registration");
            };
            move || {
                self.register(id, key, protected, datagrams, registered);
                self.entries.contains_key(&id)
            }
        }

        pub(crate) fn assert_unregistered(&mut self, source: SocketAddr) {
            assert_eq!(self.match_association(source), None);
            let RelayCommand::Unregister { id } = self.commands.try_recv().unwrap() else {
                panic!("missing cleanup");
            };
            self.unregister(id);
            assert!(self.entries.is_empty() && self.by_ip.is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_with_a_full_command_queue_wakes_the_relay() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (mut relay, handle) = Relay::new(socket).unwrap();
        let source = handle.local_addr();
        let mut setup = Box::pin(
            handle
                .clone()
                .register(ClientKey::AnyPort(source.ip()), false),
        );
        let register = tokio::select! {
            _ = &mut setup => panic!("registered without an acknowledgement"),
            register = relay.pending_registration() => register,
        };
        assert!(register());
        let registration = setup.await.unwrap();
        let sender = relay.entries[&registration.id].datagrams.downgrade();
        let permits = handle
            .commands
            .reserve_many(RELAY_QUEUE_CAPACITY)
            .await
            .unwrap();
        drop(registration);
        assert_eq!(relay.match_association(source), None);
        let task = tokio::spawn(relay.run());
        sleep(Duration::from_millis(1)).await;
        assert!(sender.upgrade().is_none(), "closed entry retained by relay");
        drop(permits);
        drop(handle);
        task.await.unwrap().unwrap();
    }

    fn ipv4_target() -> Target {
        Target::new(TargetHost::Ip(Ipv4Addr::new(192, 0, 2, 7).into()), 5353).expect("target")
    }

    #[test]
    fn parses_an_ipv4_datagram() {
        let mut datagram = vec![0x00, 0x00, 0x00, 0x01, 192, 0, 2, 7, 0x14, 0xe9];
        datagram.extend_from_slice(b"payload");
        let (target, payload) = parse_datagram(&datagram).expect("parse");
        assert_eq!(target, ipv4_target());
        assert_eq!(payload, b"payload");
    }

    #[test]
    fn parses_a_domain_datagram() {
        let mut datagram = vec![0x00, 0x00, 0x00, 0x03, 11];
        datagram.extend_from_slice(b"example.com");
        datagram.extend_from_slice(&443u16.to_be_bytes());
        datagram.extend_from_slice(b"dns");
        let (target, payload) = parse_datagram(&datagram).expect("parse");
        assert_eq!(target.domain(), Some("example.com"));
        assert_eq!(target.port, 443);
        assert_eq!(payload, b"dns");
    }

    #[test]
    fn parses_an_ipv6_datagram() {
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let mut datagram = vec![0x00, 0x00, 0x00, 0x04];
        datagram.extend_from_slice(&address.octets());
        datagram.extend_from_slice(&53u16.to_be_bytes());
        let (target, payload) = parse_datagram(&datagram).expect("parse");
        assert_eq!(
            target.ip(),
            Some(IpAddr::V6(address)),
            "ipv6 target address"
        );
        assert_eq!(payload, b"");
    }

    #[test]
    fn rejects_fragmented_datagrams() {
        let datagram = [0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0, 53];
        let error = parse_datagram(&datagram).expect_err("fragment");
        assert!(matches!(error, ProxyError::Unsupported(_)), "{error:?}");
    }

    #[test]
    fn rejects_invalid_reserved_bytes() {
        let datagram = [0x00, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 53];
        let error = parse_datagram(&datagram).expect_err("reserved");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
    }

    #[test]
    fn rejects_unsupported_address_types() {
        let datagram = [0x00, 0x00, 0x00, 0x7f, 0, 0];
        let error = parse_datagram(&datagram).expect_err("atyp");
        assert!(matches!(error, ProxyError::Unsupported(_)), "{error:?}");
    }

    #[test]
    fn rejects_truncated_datagrams() {
        for datagram in [
            Vec::new(),
            vec![0x00],
            vec![0x00, 0x00, 0x00],
            vec![0x00, 0x00, 0x00, 0x01, 127],
            vec![0x00, 0x00, 0x00, 0x03, 4, b'a'],
        ] {
            let error = parse_datagram(&datagram).expect_err("truncated");
            assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
        }
    }

    #[test]
    fn rejects_oversized_datagrams() {
        let datagram = vec![0u8; MAX_UDP_DATAGRAM + 1];
        let error = parse_datagram(&datagram).expect_err("oversized");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
    }

    #[test]
    fn encodes_ipv4_and_ipv6_replies() {
        for target in [
            ipv4_target(),
            Target::new(
                TargetHost::Ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).into()),
                443,
            )
            .expect("target"),
            Target::new(TargetHost::Domain("example.com".to_string()), 8443).expect("target"),
        ] {
            let datagram = encode_datagram(&target, b"reply").expect("encode");
            let (decoded, payload) = parse_datagram(&datagram).expect("parse");
            assert_eq!(decoded, target);
            assert_eq!(payload, b"reply");
        }
    }

    #[test]
    fn encodes_a_zero_length_payload() {
        let datagram = encode_datagram(&ipv4_target(), b"").expect("encode");
        let (decoded, payload) = parse_datagram(&datagram).expect("parse");
        assert_eq!(decoded, ipv4_target());
        assert!(payload.is_empty());
    }

    #[test]
    fn rejects_domains_that_do_not_fit_the_socks_header() {
        let target = Target::new(TargetHost::Domain("a".repeat(256)), 80).expect("target");
        let error = encode_datagram(&target, b"x").expect_err("domain");
        assert!(matches!(error, ProxyError::Protocol(_)), "{error:?}");
    }
}
