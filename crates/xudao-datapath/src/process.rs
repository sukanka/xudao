//! Best-effort process and UID attribution for client sockets.
//!
//! The resolver is invoked once per TCP connection or UDP flow, never per
//! packet. It maps the client's original socket tuple to a socket inode and UID
//! with an exact `NETLINK_SOCK_DIAG` query and, only when process metadata is
//! required, maps the inode to a process with a bounded `/proc` scan.
//!
//! Attribution failure is never an error: an unavailable lookup, a permission
//! denial, a timeout, or an ambiguous result all produce no metadata.

use std::net::SocketAddr;
use std::sync::Arc;

use xudao_proxy::ProcessMetadata;

/// Protocol of the client socket being attributed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessProtocol {
    Tcp,
    Udp,
}

/// One blocking attribution request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessQuery {
    /// Protocol of the client socket.
    pub protocol: ProcessProtocol,
    /// Local endpoint of the client's socket.
    pub client_local: SocketAddr,
    /// Remote endpoint of the client's socket.
    pub client_remote: SocketAddr,
    /// Resolve the owning process as well as the UID.
    ///
    /// When false, only the cheaper SOCK_DIAG result is requested and `/proc`
    /// is never touched.
    pub need_process: bool,
}

/// Blocking process/UID resolver.
///
/// Implementations must be safe to call from a blocking worker and must return
/// promptly enough for connection setup; callers apply their own timeout.
pub trait ProcessResolver: Send + Sync {
    fn resolve(&self, query: ProcessQuery) -> Option<ProcessMetadata>;
}

/// Resolver used on platforms without a native implementation.
#[derive(Debug, Default)]
pub struct NoopProcessResolver;

impl ProcessResolver for NoopProcessResolver {
    fn resolve(&self, _query: ProcessQuery) -> Option<ProcessMetadata> {
        None
    }
}

/// Build the resolver for the current platform.
pub fn platform_process_resolver() -> Arc<dyn ProcessResolver> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxProcessResolver::new())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Arc::new(NoopProcessResolver)
    }
}

#[cfg(target_os = "linux")]
pub use linux::LinuxProcessResolver;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, VecDeque};
    use std::fs;
    use std::hash::Hash;
    use std::io::Read;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use super::*;

    const TUPLE_CACHE_CAPACITY: usize = 4096;
    const PROCESS_CACHE_CAPACITY: usize = 4096;
    const TUPLE_TTL: Duration = Duration::from_secs(5);
    const PROCESS_TTL: Duration = Duration::from_secs(30);
    const PROC_SCAN_DEADLINE: Duration = Duration::from_millis(10);
    const MAX_PROCS: usize = 4096;
    const MAX_FDS: usize = 16_384;
    const MAX_CONCURRENT_SCANS: usize = 2;

    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLM_F_REQUEST: u16 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NL_HEADER_LEN: usize = 16;
    const DIAG_MESSAGE_LEN: usize = 72;
    const REQUEST_LEN: usize = NL_HEADER_LEN + 56;
    const REPLY_BUFFER_LEN: usize = 8192;

    const TCPF_ESTABLISHED: u32 = 1 << 0;
    const TCPF_FIN_WAIT1: u32 = 1 << 3;
    const TCPF_FIN_WAIT2: u32 = 1 << 4;
    const TCPF_TIME_WAIT: u32 = 1 << 5;
    const TCPF_CLOSE_WAIT: u32 = 1 << 7;
    const TCPF_LAST_ACK: u32 = 1 << 8;
    const TCPF_CLOSING: u32 = 1 << 10;
    const TCP_STATE_MASK: u32 = TCPF_ESTABLISHED
        | TCPF_FIN_WAIT1
        | TCPF_FIN_WAIT2
        | TCPF_TIME_WAIT
        | TCPF_CLOSE_WAIT
        | TCPF_LAST_ACK
        | TCPF_CLOSING;

    const UDPF_ESTABLISHED: u32 = 1 << 0;
    const UDPF_CLOSE: u32 = 1 << 6;
    const UDP_STATE_MASK: u32 = UDPF_ESTABLISHED | UDPF_CLOSE;

    static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(1);

    /// Tuple-to-`(uid, inode)` cache entry. `None` caches a negative result.
    type TupleValue = Option<(u32, u32)>;

    /// Inode-to-process cache entry. `None` caches a negative result.
    type ProcessValue = Option<ProcessMetadata>;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct TupleKey {
        protocol: ProcessProtocol,
        local: SocketAddr,
        remote: SocketAddr,
    }

    struct CacheEntry<V> {
        value: V,
        expires: Instant,
    }

    /// Small bounded TTL cache with FIFO eviction.
    struct TtlCache<K, V> {
        capacity: usize,
        entries: HashMap<K, CacheEntry<V>>,
        order: VecDeque<K>,
    }

    impl<K: Eq + Hash + Copy, V: Clone> TtlCache<K, V> {
        fn new(capacity: usize) -> Self {
            Self {
                capacity: capacity.max(1),
                entries: HashMap::new(),
                order: VecDeque::new(),
            }
        }

        fn get(&mut self, key: &K, now: Instant) -> Option<V> {
            let expired = self
                .entries
                .get(key)
                .is_some_and(|entry| entry.expires <= now);
            if expired {
                self.entries.remove(key);
                return None;
            }
            self.entries.get(key).map(|entry| entry.value.clone())
        }

        fn insert(&mut self, key: K, value: V, ttl: Duration, now: Instant) {
            let expires = now + ttl;
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.value = value;
                entry.expires = expires;
                return;
            }
            self.entries.insert(key, CacheEntry { value, expires });
            self.order.push_back(key);
            while self.entries.len() > self.capacity {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&oldest);
            }
            // Expired removals from `get` leave stale keys in the queue. Compact
            // periodically so the queue also has a hard bound.
            if self.order.len() > self.capacity.saturating_mul(2) {
                self.order.retain(|key| self.entries.contains_key(key));
            }
        }

        #[cfg(test)]
        fn len(&self) -> usize {
            self.entries.len()
        }

        #[cfg(test)]
        fn queued(&self) -> usize {
            self.order.len()
        }
    }

    struct ResolverCache {
        tuples: TtlCache<TupleKey, TupleValue>,
        processes: TtlCache<u32, ProcessValue>,
    }

    impl ResolverCache {
        fn new() -> Self {
            Self {
                tuples: TtlCache::new(TUPLE_CACHE_CAPACITY),
                processes: TtlCache::new(PROCESS_CACHE_CAPACITY),
            }
        }
    }

    /// Resolver backed by `NETLINK_SOCK_DIAG` and a bounded `/proc` scan.
    pub struct LinuxProcessResolver {
        cache: Mutex<ResolverCache>,
        scans: AtomicUsize,
    }

    impl Default for LinuxProcessResolver {
        fn default() -> Self {
            Self::new()
        }
    }

    impl LinuxProcessResolver {
        pub fn new() -> Self {
            Self {
                cache: Mutex::new(ResolverCache::new()),
                scans: AtomicUsize::new(0),
            }
        }

        fn lock_cache(&self) -> MutexGuard<'_, ResolverCache> {
            match self.cache.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            }
        }

        fn try_scan_slot(&self) -> Option<ScanSlot<'_>> {
            let mut active = self.scans.load(Ordering::Acquire);
            loop {
                if active >= MAX_CONCURRENT_SCANS {
                    return None;
                }
                match self.scans.compare_exchange_weak(
                    active,
                    active + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(ScanSlot(&self.scans)),
                    Err(current) => active = current,
                }
            }
        }

        fn resolve_linux(&self, query: ProcessQuery) -> Option<ProcessMetadata> {
            let local = unmap(query.client_local);
            let remote = unmap(query.client_remote);
            let key = TupleKey {
                protocol: query.protocol,
                local,
                remote,
            };

            let now = Instant::now();
            let cached = self.lock_cache().get_tuple(&key, now);
            let tuple = match cached {
                Some(value) => value,
                None => {
                    let value = lookup(query.protocol, local, remote);
                    self.lock_cache().insert_tuple(key, value, Instant::now());
                    value
                }
            };
            let (uid, inode) = tuple?;

            let uid_only = ProcessMetadata {
                uid,
                pid: None,
                name: None,
                path: None,
            };
            if !query.need_process {
                return Some(uid_only);
            }

            let now = Instant::now();
            let cached = self.lock_cache().get_process(&inode, now);
            if let Some(cached) = cached {
                return Some(match cached {
                    Some(metadata) if metadata.uid == uid => metadata,
                    _ => uid_only,
                });
            }

            let Some(_slot) = self.try_scan_slot() else {
                // The scan budget is exhausted. Do not cache a negative result:
                // this is load shedding, not evidence that the process is gone.
                return Some(uid_only);
            };
            let process = scan_inode(inode, uid, Instant::now() + PROC_SCAN_DEADLINE);
            self.lock_cache()
                .insert_process(inode, process.clone(), Instant::now());
            Some(process.unwrap_or(uid_only))
        }
    }

    impl ProcessResolver for LinuxProcessResolver {
        fn resolve(&self, query: ProcessQuery) -> Option<ProcessMetadata> {
            self.resolve_linux(query)
        }
    }

    struct ScanSlot<'a>(&'a AtomicUsize);

    impl Drop for ScanSlot<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    impl ResolverCache {
        fn get_tuple(&mut self, key: &TupleKey, now: Instant) -> Option<TupleValue> {
            self.tuples.get(key, now)
        }

        fn insert_tuple(&mut self, key: TupleKey, value: TupleValue, now: Instant) {
            self.tuples.insert(key, value, TUPLE_TTL, now);
        }

        fn get_process(&mut self, inode: &u32, now: Instant) -> Option<ProcessValue> {
            self.processes.get(inode, now)
        }

        fn insert_process(&mut self, inode: u32, value: ProcessValue, now: Instant) {
            self.processes.insert(inode, value, PROCESS_TTL, now);
        }
    }

    #[derive(Debug)]
    struct SocketQuery {
        protocol: ProcessProtocol,
        family: i32,
        local: SocketAddr,
        remote: SocketAddr,
        state_mask: u32,
    }

    #[derive(Debug, Clone, Copy)]
    struct DiagResult {
        family: u8,
        state: u8,
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        uid: u32,
        inode: u32,
    }

    /// Convert an IPv4-mapped IPv6 address to IPv4 so a dual-stack SOCKS
    /// listener produces the same tuple family as the client socket.
    fn unmap(address: SocketAddr) -> SocketAddr {
        match address {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
                None => address,
            },
            SocketAddr::V4(_) => address,
        }
    }

    fn lookup(
        protocol: ProcessProtocol,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<(u32, u32)> {
        let family = match (local.is_ipv4(), remote.is_ipv4()) {
            (true, true) => libc::AF_INET,
            (false, false) if local.is_ipv6() && remote.is_ipv6() => libc::AF_INET6,
            _ => return None,
        };
        let state_mask = match protocol {
            ProcessProtocol::Tcp => TCP_STATE_MASK,
            ProcessProtocol::Udp => UDP_STATE_MASK,
        };
        let query = SocketQuery {
            protocol,
            family,
            local,
            remote,
            state_mask,
        };
        let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let request = build_request(&query, sequence)?;
        let socket = netlink_socket()?;
        if !send_request(socket.as_raw_fd(), &request) {
            return None;
        }
        receive(socket.as_raw_fd(), sequence, &query)
    }

    /// Build the exact `SOCK_DIAG_BY_FAMILY` request.
    ///
    /// TCP uses the client tuple directly (`local -> remote`). UDP must reverse
    /// it (`remote -> local`): the kernel's UDP exact handler looks up the local
    /// socket from the peer and local endpoint, so the TCP orientation returns
    /// the server socket or `ENOENT`.
    fn build_request(query: &SocketQuery, sequence: u32) -> Option<[u8; REQUEST_LEN]> {
        let (source, destination) = match query.protocol {
            ProcessProtocol::Tcp => (query.local, query.remote),
            ProcessProtocol::Udp => (query.remote, query.local),
        };
        let mut request = [0u8; REQUEST_LEN];
        request[0..4].copy_from_slice(&(REQUEST_LEN as u32).to_ne_bytes());
        request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        request[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        request[8..12].copy_from_slice(&sequence.to_ne_bytes());
        request[16] = u8::try_from(query.family).ok()?;
        request[17] = match query.protocol {
            ProcessProtocol::Tcp => u8::try_from(libc::IPPROTO_TCP).ok()?,
            ProcessProtocol::Udp => u8::try_from(libc::IPPROTO_UDP).ok()?,
        };
        request[20..24].copy_from_slice(&query.state_mask.to_ne_bytes());
        request[24..26].copy_from_slice(&source.port().to_be_bytes());
        request[26..28].copy_from_slice(&destination.port().to_be_bytes());
        write_ip(&mut request[28..44], source.ip())?;
        write_ip(&mut request[44..60], destination.ip())?;
        request[64..68].copy_from_slice(&u32::MAX.to_ne_bytes());
        request[68..72].copy_from_slice(&u32::MAX.to_ne_bytes());
        Some(request)
    }

    fn write_ip(buffer: &mut [u8], address: IpAddr) -> Option<()> {
        match address {
            IpAddr::V4(v4) => {
                buffer.get_mut(..4)?.copy_from_slice(&v4.octets());
                if let Some(rest) = buffer.get_mut(4..) {
                    rest.fill(0);
                }
            }
            IpAddr::V6(v6) => {
                buffer.get_mut(..16)?.copy_from_slice(&v6.octets());
            }
        }
        Some(())
    }

    fn netlink_socket() -> Option<OwnedFd> {
        // SAFETY: `socket` has no pointer preconditions. A negative return value
        // is checked below; the socket is a fresh descriptor owned by us.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_SOCK_DIAG,
            )
        };
        if raw < 0 {
            return None;
        }
        // SAFETY: `raw` is a newly created descriptor that nothing else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let address = netlink_address();
        // SAFETY: `address` is a valid `sockaddr_nl` for the duration of the
        // call and the length matches its size.
        let bound = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        if bound != 0 {
            return None;
        }
        set_receive_timeout(socket.as_raw_fd());
        Some(socket)
    }

    fn netlink_address() -> libc::sockaddr_nl {
        // SAFETY: `sockaddr_nl` is a plain C struct for which an all-zero bit
        // pattern is valid; the family is assigned before the value is used.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        address
    }

    fn set_receive_timeout(fd: RawFd) {
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        // SAFETY: `fd` is a valid netlink socket and `timeout` points to a valid
        // `timeval` of the stated size.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            );
        }
    }

    fn send_request(fd: RawFd, request: &[u8; REQUEST_LEN]) -> bool {
        let address = netlink_address();
        // SAFETY: `fd` is a valid netlink socket, `request` is a live buffer,
        // and `address` is a valid kernel destination of the stated size.
        let sent = unsafe {
            libc::sendto(
                fd,
                request.as_ptr().cast(),
                request.len(),
                0,
                (&address as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        sent == request.len() as isize
    }

    fn receive(fd: RawFd, sequence: u32, query: &SocketQuery) -> Option<(u32, u32)> {
        let mut buffer = [0u8; REPLY_BUFFER_LEN];
        // SAFETY: `fd` is a valid socket, `buffer` is writable, and the length
        // matches the buffer's allocation.
        let received = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if received <= 0 {
            return None;
        }
        let length = usize::try_from(received).ok()?;
        parse_replies(buffer.get(..length)?, sequence, query)
    }

    fn parse_replies(buffer: &[u8], sequence: u32, query: &SocketQuery) -> Option<(u32, u32)> {
        let mut offset = 0usize;
        let mut found: Option<(u32, u32)> = None;
        while buffer.len().saturating_sub(offset) >= NL_HEADER_LEN {
            let length = read_u32_ne(buffer.get(offset..offset + 4)?)? as usize;
            if length < NL_HEADER_LEN || length > buffer.len() - offset {
                return None;
            }
            let message = buffer.get(offset..offset + length)?;
            let kind = read_u16_ne(message.get(4..6)?)?;
            let message_sequence = read_u32_ne(message.get(8..12)?)?;
            offset += align4(length);
            if message_sequence != sequence {
                continue;
            }
            match kind {
                NLMSG_DONE => break,
                NLMSG_ERROR => {
                    if message.len() < NL_HEADER_LEN + 4 {
                        return None;
                    }
                    let error = read_i32_ne(message.get(NL_HEADER_LEN..NL_HEADER_LEN + 4)?)?;
                    if error != 0 {
                        return None;
                    }
                }
                SOCK_DIAG_BY_FAMILY => {
                    let result = parse_diag_message(message)?;
                    if !acceptable(&result, query) {
                        return None;
                    }
                    match found {
                        None => found = Some((result.uid, result.inode)),
                        Some((_, inode)) if inode == result.inode => {}
                        Some(_) => return None,
                    }
                }
                _ => {}
            }
        }
        found
    }

    fn parse_diag_message(message: &[u8]) -> Option<DiagResult> {
        if message.len() < NL_HEADER_LEN + DIAG_MESSAGE_LEN {
            return None;
        }
        let family = *message.get(NL_HEADER_LEN)?;
        let state = *message.get(NL_HEADER_LEN + 1)?;
        let local_port = read_u16_be(message.get(NL_HEADER_LEN + 4..NL_HEADER_LEN + 6)?)?;
        let remote_port = read_u16_be(message.get(NL_HEADER_LEN + 6..NL_HEADER_LEN + 8)?)?;
        let local_ip = read_ip(family, message.get(NL_HEADER_LEN + 8..NL_HEADER_LEN + 24)?)?;
        let remote_ip = read_ip(family, message.get(NL_HEADER_LEN + 24..NL_HEADER_LEN + 40)?)?;
        let uid = read_u32_ne(message.get(NL_HEADER_LEN + 64..NL_HEADER_LEN + 68)?)?;
        let inode = read_u32_ne(message.get(NL_HEADER_LEN + 68..NL_HEADER_LEN + 72)?)?;
        Some(DiagResult {
            family,
            state,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            uid,
            inode,
        })
    }

    fn acceptable(result: &DiagResult, query: &SocketQuery) -> bool {
        if i32::from(result.family) != query.family
            || !state_allowed(result.state, query.state_mask)
            || result.inode == 0
            || result.local_port == 0
        {
            return false;
        }
        match query.protocol {
            ProcessProtocol::Tcp => {
                result.local_port == query.local.port()
                    && result.remote_port == query.remote.port()
                    && result.local_ip == query.local.ip()
                    && result.remote_ip == query.remote.ip()
            }
            ProcessProtocol::Udp => {
                let remote_matches = match result.remote_port {
                    0 => true,
                    port => port == query.remote.port() && result.remote_ip == query.remote.ip(),
                };
                result.local_port == query.local.port()
                    && remote_matches
                    && (result.local_ip.is_unspecified() || result.local_ip == query.local.ip())
            }
        }
    }

    fn state_allowed(state: u8, mask: u32) -> bool {
        let Some(shift) = state.checked_sub(1).map(u32::from) else {
            return false;
        };
        mask.checked_shr(shift).is_some_and(|bits| bits & 1 == 1)
    }

    fn read_ip(family: u8, buffer: &[u8]) -> Option<IpAddr> {
        match i32::from(family) {
            libc::AF_INET => {
                let octets: [u8; 4] = buffer.get(..4)?.try_into().ok()?;
                Some(IpAddr::from(octets))
            }
            libc::AF_INET6 => {
                let octets: [u8; 16] = buffer.get(..16)?.try_into().ok()?;
                Some(IpAddr::from(octets))
            }
            _ => None,
        }
    }

    fn read_u16_be(buffer: &[u8]) -> Option<u16> {
        Some(u16::from_be_bytes(buffer.get(..2)?.try_into().ok()?))
    }

    fn read_u16_ne(buffer: &[u8]) -> Option<u16> {
        Some(u16::from_ne_bytes(buffer.get(..2)?.try_into().ok()?))
    }

    fn read_u32_ne(buffer: &[u8]) -> Option<u32> {
        Some(u32::from_ne_bytes(buffer.get(..4)?.try_into().ok()?))
    }

    fn read_i32_ne(buffer: &[u8]) -> Option<i32> {
        Some(i32::from_ne_bytes(buffer.get(..4)?.try_into().ok()?))
    }

    fn align4(length: usize) -> usize {
        (length + 3) & !3
    }

    fn scan_inode(inode: u32, uid: u32, deadline: Instant) -> Option<ProcessMetadata> {
        let effective_uid = effective_uid();
        // A non-root resolver can only read its own processes. Do not spend the
        // scan budget walking PIDs whose fds will be denied.
        if effective_uid != 0 && uid != effective_uid {
            return None;
        }
        let processes = fs::read_dir("/proc").ok()?;
        let mut pids = 0usize;
        let mut fds = 0usize;
        for process in processes.flatten() {
            if Instant::now() >= deadline || pids >= MAX_PROCS {
                return None;
            }
            let Some(pid) = process
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            pids += 1;
            let directory = process.path();
            let Ok(metadata) = fs::metadata(&directory) else {
                continue;
            };
            if effective_uid != 0 && metadata.uid() != uid {
                continue;
            }
            let Ok(entries) = fs::read_dir(directory.join("fd")) else {
                continue;
            };
            for entry in entries.flatten() {
                fds += 1;
                if fds >= MAX_FDS || Instant::now() >= deadline {
                    return None;
                }
                let Ok(target) = fs::read_link(entry.path()) else {
                    continue;
                };
                if socket_inode(&target) == Some(inode) {
                    return Some(read_process(pid, uid, &directory));
                }
            }
        }
        None
    }

    fn read_process(pid: u32, uid: u32, directory: &Path) -> ProcessMetadata {
        let name = read_comm(directory);
        let path = fs::read_link(directory.join("exe"))
            .ok()
            .map(|path| Arc::<str>::from(path.to_string_lossy().as_ref()));
        ProcessMetadata {
            uid,
            pid: Some(pid),
            name,
            path,
        }
    }

    fn read_comm(directory: &Path) -> Option<Arc<str>> {
        let mut file = fs::File::open(directory.join("comm")).ok()?;
        let mut buffer = [0u8; 64];
        let read = file.read(&mut buffer).ok()?;
        parse_comm(buffer.get(..read)?)
    }

    fn parse_comm(bytes: &[u8]) -> Option<Arc<str>> {
        let text = String::from_utf8_lossy(bytes);
        let text = text.trim_end_matches(['\n', '\r']);
        if text.is_empty() {
            None
        } else {
            Some(Arc::from(text))
        }
    }

    fn socket_inode(target: &Path) -> Option<u32> {
        let text = target.to_str()?;
        text.strip_prefix("socket:[")?
            .strip_suffix(']')?
            .parse()
            .ok()
    }

    fn effective_uid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

        fn tcp_query() -> SocketQuery {
            SocketQuery {
                protocol: ProcessProtocol::Tcp,
                family: libc::AF_INET,
                local: SocketAddr::from(([127, 0, 0, 1], 40_000)),
                remote: SocketAddr::from(([198, 51, 100, 10], 80)),
                state_mask: TCP_STATE_MASK,
            }
        }

        fn udp_query() -> SocketQuery {
            SocketQuery {
                protocol: ProcessProtocol::Udp,
                family: libc::AF_INET,
                local: SocketAddr::from(([10, 0, 0, 2], 50_000)),
                remote: SocketAddr::from(([198, 51, 100, 10], 53)),
                state_mask: UDP_STATE_MASK,
            }
        }

        fn diag_reply(
            query: &SocketQuery,
            state: u8,
            local: SocketAddr,
            remote: SocketAddr,
            uid: u32,
            inode: u32,
        ) -> Vec<u8> {
            let mut message = vec![0u8; NL_HEADER_LEN + DIAG_MESSAGE_LEN];
            let length = u32::try_from(message.len()).expect("message length");
            message[0..4].copy_from_slice(&length.to_ne_bytes());
            message[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
            message[8..12].copy_from_slice(&1u32.to_ne_bytes());
            message[NL_HEADER_LEN] = u8::try_from(query.family).expect("family");
            message[NL_HEADER_LEN + 1] = state;
            message[NL_HEADER_LEN + 4..NL_HEADER_LEN + 6]
                .copy_from_slice(&local.port().to_be_bytes());
            message[NL_HEADER_LEN + 6..NL_HEADER_LEN + 8]
                .copy_from_slice(&remote.port().to_be_bytes());
            write_ip(
                &mut message[NL_HEADER_LEN + 8..NL_HEADER_LEN + 24],
                local.ip(),
            )
            .expect("local address");
            write_ip(
                &mut message[NL_HEADER_LEN + 24..NL_HEADER_LEN + 40],
                remote.ip(),
            )
            .expect("remote address");
            message[NL_HEADER_LEN + 64..NL_HEADER_LEN + 68].copy_from_slice(&uid.to_ne_bytes());
            message[NL_HEADER_LEN + 68..NL_HEADER_LEN + 72].copy_from_slice(&inode.to_ne_bytes());
            message
        }

        #[test]
        fn tcp_request_uses_client_tuple_in_network_order() {
            let query = tcp_query();
            let request = build_request(&query, 7).expect("request");
            assert_eq!(read_u32_ne(&request[0..4]), Some(REQUEST_LEN as u32));
            assert_eq!(read_u16_ne(&request[4..6]), Some(SOCK_DIAG_BY_FAMILY));
            assert_eq!(read_u16_ne(&request[6..8]), Some(NLM_F_REQUEST));
            assert_eq!(read_u32_ne(&request[8..12]), Some(7));
            assert_eq!(request[16], libc::AF_INET as u8);
            assert_eq!(request[17], libc::IPPROTO_TCP as u8);
            assert_eq!(read_u32_ne(&request[20..24]), Some(TCP_STATE_MASK));
            assert_eq!(read_u16_be(&request[24..26]), Some(40_000));
            assert_eq!(read_u16_be(&request[26..28]), Some(80));
            assert_eq!(&request[28..32], &[127, 0, 0, 1]);
            assert_eq!(&request[44..48], &[198, 51, 100, 10]);
        }

        #[test]
        fn udp_request_reverses_the_endpoints() {
            let query = udp_query();
            let request = build_request(&query, 8).expect("request");
            assert_eq!(request[17], libc::IPPROTO_UDP as u8);
            assert_eq!(read_u32_ne(&request[20..24]), Some(UDP_STATE_MASK));
            assert_eq!(read_u16_be(&request[24..26]), Some(53));
            assert_eq!(read_u16_be(&request[26..28]), Some(50_000));
            assert_eq!(&request[28..32], &[198, 51, 100, 10]);
            assert_eq!(&request[44..48], &[10, 0, 0, 2]);
        }

        #[test]
        fn ipv6_request_uses_the_sixteen_byte_addresses() {
            let local = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                4_000,
                0,
                0,
            ));
            let remote = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
                443,
                0,
                0,
            ));
            let query = SocketQuery {
                protocol: ProcessProtocol::Tcp,
                family: libc::AF_INET6,
                local,
                remote,
                state_mask: TCP_STATE_MASK,
            };
            let request = build_request(&query, 9).expect("request");
            assert_eq!(request[16], libc::AF_INET6 as u8);
            assert_eq!(
                &request[28..44],
                &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets()
            );
            assert_eq!(
                &request[44..60],
                &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets()
            );
        }

        #[test]
        fn udp_ipv6_request_reverses_the_endpoints() {
            let local = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                5_000,
                0,
                0,
            ));
            let remote = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
                53,
                0,
                0,
            ));
            let query = SocketQuery {
                protocol: ProcessProtocol::Udp,
                family: libc::AF_INET6,
                local,
                remote,
                state_mask: UDP_STATE_MASK,
            };
            let request = build_request(&query, 10).expect("request");
            assert_eq!(request[16], libc::AF_INET6 as u8);
            assert_eq!(request[17], libc::IPPROTO_UDP as u8);
            assert_eq!(read_u16_be(&request[24..26]), Some(53));
            assert_eq!(read_u16_be(&request[26..28]), Some(5_000));
            assert_eq!(
                &request[28..44],
                &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets()
            );
            assert_eq!(
                &request[44..60],
                &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets()
            );
        }

        #[test]
        fn parses_an_ipv6_diag_reply() {
            let local = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                4_000,
                0,
                0,
            ));
            let remote = SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
                443,
                0,
                0,
            ));
            let query = SocketQuery {
                protocol: ProcessProtocol::Tcp,
                family: libc::AF_INET6,
                local,
                remote,
                state_mask: TCP_STATE_MASK,
            };
            let reply = diag_reply(&query, 1, local, remote, 1000, 88);
            assert_eq!(parse_replies(&reply, 1, &query), Some((1000, 88)));
        }

        #[test]
        fn mixed_family_queries_are_rejected() {
            let local = SocketAddr::from(([127, 0, 0, 1], 40_000));
            let remote = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 80, 0, 0));
            assert!(lookup(ProcessProtocol::Tcp, local, remote).is_none());
        }

        #[test]
        fn ipv4_mapped_addresses_are_normalized() {
            let mapped = SocketAddr::V6(SocketAddrV6::new(
                Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped(),
                4_000,
                0,
                0,
            ));
            assert_eq!(
                unmap(mapped),
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4_000))
            );
        }

        #[test]
        fn parses_an_exact_diag_reply() {
            let query = tcp_query();
            let reply = diag_reply(&query, 1, query.local, query.remote, 1000, 4242);
            assert_eq!(parse_replies(&reply, 1, &query), Some((1000, 4242)));
        }

        #[test]
        fn parses_an_unconnected_udp_reply() {
            let query = udp_query();
            let local = SocketAddr::from(([0, 0, 0, 0], 50_000));
            let remote = SocketAddr::from(([0, 0, 0, 0], 0));
            let reply = diag_reply(&query, 7, local, remote, 1000, 5150);
            assert_eq!(parse_replies(&reply, 1, &query), Some((1000, 5150)));
        }

        #[test]
        fn rejects_a_connected_udp_reply_with_a_different_peer() {
            let query = udp_query();
            let wrong_peer = SocketAddr::from(([198, 51, 100, 11], 53));
            let reply = diag_reply(&query, 1, query.local, wrong_peer, 1000, 11);
            assert_eq!(parse_replies(&reply, 1, &query), None);
        }

        #[test]
        fn rejects_listeners_and_inode_zero() {
            let query = tcp_query();
            let listener = diag_reply(&query, 10, query.local, query.remote, 0, 77);
            assert_eq!(parse_replies(&listener, 1, &query), None);

            let time_wait = diag_reply(&query, 1, query.local, query.remote, 1000, 0);
            assert_eq!(parse_replies(&time_wait, 1, &query), None);
        }

        #[test]
        fn rejects_ambiguous_inodes() {
            let query = tcp_query();
            let mut reply = diag_reply(&query, 1, query.local, query.remote, 1000, 11);
            let second = diag_reply(&query, 1, query.local, query.remote, 1000, 12);
            reply.extend_from_slice(&second);
            assert_eq!(parse_replies(&reply, 1, &query), None);
        }

        #[test]
        fn rejects_a_mismatched_reply_tuple() {
            let query = tcp_query();
            let wrong_port = SocketAddr::from(([127, 0, 0, 1], 40_001));
            let reply = diag_reply(&query, 1, wrong_port, query.remote, 1000, 11);
            assert_eq!(parse_replies(&reply, 1, &query), None);
        }

        #[test]
        fn nlmsg_error_replies_are_negative() {
            let query = tcp_query();
            let mut reply = vec![0u8; NL_HEADER_LEN + 4];
            let length = reply.len() as u32;
            reply[0..4].copy_from_slice(&length.to_ne_bytes());
            reply[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
            reply[8..12].copy_from_slice(&1u32.to_ne_bytes());
            reply[NL_HEADER_LEN..NL_HEADER_LEN + 4].copy_from_slice(&(-libc::ENOENT).to_ne_bytes());
            assert_eq!(parse_replies(&reply, 1, &query), None);
        }

        #[test]
        fn malformed_replies_never_panic() {
            let query = tcp_query();
            let reply = diag_reply(&query, 1, query.local, query.remote, 1000, 11);
            for length in 0..reply.len() {
                let _ = parse_replies(&reply[..length], 1, &query);
            }
            let garbage = [0xffu8; 128];
            assert_eq!(parse_replies(&garbage, 1, &query), None);
        }

        #[test]
        fn parses_socket_links_and_comm_names() {
            assert_eq!(socket_inode(Path::new("socket:[4242]")), Some(4242));
            assert_eq!(socket_inode(Path::new("socket:[abc]")), None);
            assert_eq!(socket_inode(Path::new("pipe:[4242]")), None);
            assert_eq!(parse_comm(b"git\n").as_deref(), Some("git"));
            assert_eq!(parse_comm(b"\n"), None);
            assert!(parse_comm(b"\xff\xfe").is_some());
        }

        #[test]
        fn caches_are_bounded_and_ttl_aware() {
            let now = Instant::now();
            let mut cache = TtlCache::new(2);
            cache.insert(1u32, Some(1u32), Duration::from_secs(5), now);
            cache.insert(2u32, None, Duration::from_secs(5), now);
            cache.insert(3u32, Some(3u32), Duration::from_secs(5), now);
            assert!(cache.len() <= 2);
            assert_eq!(cache.get(&1, now), None);
            assert_eq!(cache.get(&3, now), Some(Some(3)));

            cache.insert(4u32, Some(4u32), Duration::from_millis(1), now);
            assert_eq!(cache.get(&4, now + Duration::from_millis(2)), None);

            for key in 5u32..1_000 {
                cache.insert(key, Some(key), Duration::from_secs(5), now);
                let _ = cache.get(&key, now + Duration::from_secs(6));
            }
            assert!(cache.len() <= 2);
            assert!(cache.queued() <= 4);
        }

        #[test]
        fn state_masks_cover_expected_states() {
            assert!(state_allowed(1, TCP_STATE_MASK));
            assert!(state_allowed(4, TCP_STATE_MASK));
            assert!(state_allowed(11, TCP_STATE_MASK));
            assert!(!state_allowed(2, TCP_STATE_MASK));
            assert!(!state_allowed(10, TCP_STATE_MASK));
            assert!(state_allowed(1, UDP_STATE_MASK));
            assert!(state_allowed(7, UDP_STATE_MASK));
            assert!(!state_allowed(10, UDP_STATE_MASK));
            assert!(!state_allowed(0, UDP_STATE_MASK));
            assert!(!state_allowed(200, UDP_STATE_MASK));
        }
    }
}
