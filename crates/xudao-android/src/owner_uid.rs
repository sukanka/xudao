//! Best-effort attribution of an admitted flow to an Android app socket.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, watch};
use xudao_proxy::ProcessMetadata;

const QUEUE_DEPTH: usize = 16;
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(250);

/// IP protocol numbers accepted by `ConnectivityManager.getConnectionOwnerUid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum OwnerProtocol {
    Tcp = 6,
    Udp = 17,
}

type Lookup = dyn Fn(OwnerProtocol, SocketAddr, SocketAddr) -> i32 + Send + Sync;

struct Registration {
    lookup: Box<Lookup>,
    worker: Arc<SyncSender<Request>>,
}

struct Request {
    registration: watch::Receiver<Option<Arc<Registration>>>,
    protocol: OwnerProtocol,
    local: SocketAddr,
    remote: SocketAddr,
    deadline: Instant,
    reply: oneshot::Sender<i32>,
}

fn serve_requests(requests: Receiver<Request>) {
    for request in requests {
        if request.reply.is_closed() || Instant::now() >= request.deadline {
            continue;
        }
        // Release the watch read lock before entering JNI. This Arc keeps the
        // same worker available across a restart until the Binder call returns.
        let registration = request.registration.borrow().clone();
        if let Some(active) = registration {
            let uid = catch_unwind(AssertUnwindSafe(|| {
                (active.lookup)(request.protocol, request.local, request.remote)
            }))
            .unwrap_or(-1);
            let _ = request.reply.send(uid);
        }
    }
}

#[derive(Default)]
struct State {
    current: Option<OwnerUidResolver>,
    worker: Weak<SyncSender<Request>>,
    thread: Option<thread::JoinHandle<()>>,
}

/// One active VPN registration and at most one worker making Binder calls,
/// including calls already in flight when Android revokes the service.
#[derive(Default)]
pub struct OwnerUidRegistry(Mutex<State>);

impl OwnerUidRegistry {
    /// Install the exact host addresses assigned by `VpnService.Builder`. The
    /// callback receives the app's local and original remote endpoints, in that
    /// order. Negative results represent unavailable attribution.
    pub fn install(
        &self,
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        lookup: impl Fn(OwnerProtocol, SocketAddr, SocketAddr) -> i32 + Send + Sync + 'static,
    ) -> bool {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.current.is_some() || ipv4.is_unspecified() || ipv6.is_unspecified() {
            return false;
        }
        let mut retired = None;
        let worker = match state.worker.upgrade() {
            Some(worker) => worker,
            None => {
                let (sender, requests) = sync_channel(QUEUE_DEPTH);
                let Ok(thread) = thread::Builder::new()
                    .name("xudao-owner-uid".into())
                    .spawn(move || serve_requests(requests))
                else {
                    return false;
                };
                retired = state.thread.replace(thread);
                let worker = Arc::new(sender);
                state.worker = Arc::downgrade(&worker);
                worker
            }
        };
        let registration = Registration {
            lookup: Box::new(lookup),
            worker,
        };
        state.current = Some(OwnerUidResolver {
            ipv4,
            ipv6,
            active: watch::Sender::new(Some(Arc::new(registration))),
        });
        drop(state);
        if let Some(thread) = retired {
            // Its last sender is gone, so it can only finish draining expired work.
            let _ = thread.join();
        }
        true
    }

    /// Pin the current service generation for the lifetime of a dispatcher.
    pub fn current(&self) -> Option<OwnerUidResolver> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current
            .clone()
    }

    /// Wake waiting flows and disconnect the worker once its current call returns.
    pub fn revoke(&self) {
        let old = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state
                .current
                .take()
                .and_then(|resolver| resolver.active.send_replace(None))
        };
        drop(old);
    }

    /// The JVM is releasing the native library. The global class reference pins
    /// the loader through an in-flight JNI call. Join the worker before unmapping.
    #[cfg(all(target_os = "android", feature = "jni"))]
    pub(crate) fn unload(&self) {
        self.revoke();
        let worker = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .thread
            .take();
        if let Some(thread) = worker {
            let _ = thread.join();
        }
    }
}

impl Drop for OwnerUidRegistry {
    fn drop(&mut self) {
        self.revoke();
    }
}

#[cfg(all(target_os = "android", feature = "jni"))]
pub(crate) static ANDROID_OWNERS: std::sync::LazyLock<OwnerUidRegistry> =
    std::sync::LazyLock::new(OwnerUidRegistry::default);

/// A service-scoped resolver for use once per admitted TCP connection or UDP flow.
#[derive(Clone)]
pub struct OwnerUidResolver {
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
    active: watch::Sender<Option<Arc<Registration>>>,
}

impl OwnerUidResolver {
    /// Snapshot the JNI registration after service setup. Host callers inject
    /// an isolated registration with [`OwnerUidRegistry::current`].
    pub fn for_vpn_service() -> Option<Self> {
        #[cfg(all(target_os = "android", feature = "jni"))]
        {
            ANDROID_OWNERS.current()
        }
        #[cfg(not(all(target_os = "android", feature = "jni")))]
        {
            None
        }
    }

    /// Return only a UID for the exact original tuple. Overload, timeout, callback
    /// failure and revocation all let the handler continue with ordinary routing.
    pub async fn resolve(
        &self,
        protocol: OwnerProtocol,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Option<Arc<ProcessMetadata>> {
        let assigned = match local.ip() {
            IpAddr::V4(ip) => ip == self.ipv4,
            IpAddr::V6(ip) => ip == self.ipv6,
        };
        if !assigned
            || local.is_ipv4() != remote.is_ipv4()
            || local.port() == 0
            || remote.port() == 0
            || remote.ip().is_unspecified()
        {
            return None;
        }
        let mut registration = self.active.subscribe();
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        let (reply, uid) = oneshot::channel();
        let request = Request {
            registration: registration.clone(),
            protocol,
            local,
            remote,
            deadline,
            reply,
        };
        registration
            .borrow()
            .as_ref()?
            .worker
            .try_send(request)
            .ok()?;
        let uid = tokio::select! {
            biased;
            _ = registration.changed() => return None,
            result = tokio::time::timeout_at(deadline.into(), uid) => result.ok()?.ok()?,
        };
        if registration.borrow().is_none() || Instant::now() >= deadline {
            return None;
        }
        Some(Arc::new(ProcessMetadata {
            uid: u32::try_from(uid).ok()?,
            pid: None,
            name: None,
            path: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    use tokio::sync::mpsc;

    use super::*;

    const V4: Ipv4Addr = Ipv4Addr::new(10, 111, 0, 1);
    const V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x111, 0, 0, 0, 0, 0, 1);
    const WAIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn tcp_uses_both_original_ipv6_endpoints_and_requires_an_exact_tuple() {
        let registry = OwnerUidRegistry::default();
        let local = SocketAddr::from((V6, 49123));
        let remote: SocketAddr = "[2001:db8::80]:443".parse().unwrap();
        let (calls, mut observed) = mpsc::unbounded_channel();
        assert!(
            registry.install(V4, V6, move |protocol, source, destination| {
                calls.send((protocol, source, destination)).unwrap();
                10234
            })
        );
        let resolver = registry.current().unwrap();
        assert!(!registry.install(V4, V6, |_, _, _| 123));
        for (source, destination) in [
            (SocketAddr::from((V6, 0)), remote),
            (local, SocketAddr::from((V6, 0))),
            (local, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 443))),
            (local, SocketAddr::from((V4, 443))),
            (remote, local),
        ] {
            assert!(
                resolver
                    .resolve(OwnerProtocol::Tcp, source, destination)
                    .await
                    .is_none()
            );
        }
        let owner = resolver
            .resolve(OwnerProtocol::Tcp, local, remote)
            .await
            .unwrap();
        assert_eq!(owner.uid, 10234);
        assert_eq!(
            observed.try_recv().unwrap(),
            (OwnerProtocol::Tcp, local, remote)
        );
        assert!(observed.try_recv().is_err());
        drop(registry);
        assert!(
            resolver
                .resolve(OwnerProtocol::Tcp, local, remote)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn revoke_wakes_waiters_and_a_restart_reuses_the_inflight_worker() {
        let registry = OwnerUidRegistry::default();
        let (entered, mut started) = mpsc::channel(1);
        let (release, wait) = std::sync::mpsc::channel();
        let wait = Mutex::new(wait);
        assert!(registry.install(V4, V6, move |_, _, _| {
            entered.try_send(thread::current().id()).unwrap();
            wait.lock().unwrap().recv().unwrap();
            0
        }));
        let old = registry.current().unwrap();
        let local = SocketAddr::from((V4, 49123));
        let remote = SocketAddr::from(([198, 51, 100, 1], 443));
        let pending = tokio::spawn({
            let resolver = old.clone();
            async move { resolver.resolve(OwnerProtocol::Tcp, local, remote).await }
        });
        let first_thread = tokio::time::timeout(WAIT, started.recv())
            .await
            .unwrap()
            .unwrap();
        registry.revoke();
        registry.revoke();
        assert!(registry.current().is_none());
        assert!(pending.await.unwrap().is_none());
        let (called, mut next) = mpsc::channel(1);
        assert!(registry.install(V4, V6, move |_, _, _| {
            called.try_send(thread::current().id()).unwrap();
            10001
        }));
        assert!(
            old.resolve(OwnerProtocol::Tcp, local, remote)
                .await
                .is_none()
        );
        release.send(()).unwrap();
        let new = registry.current().unwrap();
        assert_eq!(
            new.resolve(OwnerProtocol::Udp, local, remote)
                .await
                .unwrap()
                .uid,
            10001
        );
        assert_eq!(next.try_recv().unwrap(), first_thread);
    }

    #[tokio::test]
    async fn full_queue_returns_immediately_and_timed_out_work_keeps_its_worker() {
        let registry = OwnerUidRegistry::default();
        let (entered, mut started) = mpsc::channel(1);
        let (release, wait) = std::sync::mpsc::channel();
        let wait = Mutex::new(wait);
        assert!(registry.install(V4, V6, move |_, _, _| {
            entered.try_send(()).unwrap();
            wait.lock().unwrap().recv().unwrap();
            42
        }));
        let resolver = registry.current().unwrap();
        let local = SocketAddr::from((V4, 51000));
        let remote = SocketAddr::from(([192, 0, 2, 1], 443));
        let first = tokio::spawn({
            let resolver = resolver.clone();
            async move { resolver.resolve(OwnerProtocol::Udp, local, remote).await }
        });
        tokio::time::timeout(WAIT, started.recv())
            .await
            .unwrap()
            .unwrap();
        let mut queued = Vec::new();
        for _ in 0..QUEUE_DEPTH {
            let mut query = Box::pin(resolver.resolve(OwnerProtocol::Udp, local, remote));
            assert!(
                query
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            queued.push(query);
        }
        let mut overflow = Box::pin(resolver.resolve(OwnerProtocol::Udp, local, remote));
        assert_eq!(
            overflow
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(None)
        );
        assert!(
            tokio::time::timeout(WAIT, first)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        drop(queued);
        registry.revoke();
        release.send(()).unwrap();
        // All queued receivers are gone. The old callback and its sender drop
        // when the worker returns, even though this resolver snapshot lives on.
        assert_eq!(
            tokio::time::timeout(WAIT, started.recv()).await.unwrap(),
            None
        );
    }
}
