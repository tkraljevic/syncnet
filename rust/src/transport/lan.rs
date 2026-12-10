use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

use super::backoff::ErrorBackoff;

/// Default per-attempt TCP connect timeout for LAN dialers.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Default debounce window for coalescing rapid local mutations into one sync pass.
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_millis(300);

/// Default periodic safety-net sync interval when no local changes occurred.
pub const DEFAULT_PERIODIC_INTERVAL: Duration = Duration::from_secs(30);

/// Default maximum concurrent incoming unauthenticated TLS handshakes.
pub const DEFAULT_MAX_CONCURRENT_HANDSHAKES: usize = 32;

/// Default maximum concurrent active authenticated exchange conversations.
pub const DEFAULT_MAX_CONCURRENT_CONVERSATIONS: usize = 4;

/// Reason the coalesced sync loop woke up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerWake {
    LocalChange,
    Periodic,
    Cancelled,
}

/// Coalesces bursts of local change notifications within `debounce` while ensuring at least one
/// periodic wakeup every `periodic` interval.
#[derive(Debug, Clone)]
pub struct CoalescedTrigger {
    notify: Arc<Notify>,
    debounce: Duration,
    periodic: Duration,
}

impl CoalescedTrigger {
    #[must_use]
    pub fn new(debounce: Duration, periodic: Duration) -> Self {
        Self {
            notify: Arc::new(Notify::new()),
            debounce,
            periodic,
        }
    }

    pub fn notify_change(&self) {
        self.notify.notify_one();
    }

    pub async fn next_wake(&self, cancel: &CancellationToken) -> TriggerWake {
        tokio::select! {
            _ = cancel.cancelled() => return TriggerWake::Cancelled,
            _ = tokio::time::sleep(self.periodic) => return TriggerWake::Periodic,
            _ = self.notify.notified() => {}
        }

        // Coalesce additional bursts arriving inside the debounce window.
        let deadline = Instant::now() + self.debounce;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return TriggerWake::LocalChange;
            }
            tokio::select! {
                _ = cancel.cancelled() => return TriggerWake::Cancelled,
                _ = tokio::time::sleep(remaining) => return TriggerWake::LocalChange,
                _ = self.notify.notified() => {}
            }
        }
    }
}

/// Tracks peers that currently have an active exchange conversation in flight (at most one per key).
#[derive(Debug, Clone, Default)]
pub struct ActivePeers {
    inner: Arc<Mutex<HashSet<[u8; 32]>>>,
}

impl ActivePeers {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to claim the exclusive conversation slot for `peer_key`.
    /// Returns `None` if a conversation with that peer is already in progress.
    pub fn try_acquire(&self, peer_key: [u8; 32]) -> Option<PeerFlightGuard> {
        let mut set = self.inner.lock().ok()?;
        if !set.insert(peer_key) {
            return None;
        }
        Some(PeerFlightGuard {
            inner: Arc::clone(&self.inner),
            peer_key,
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|s| s.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// RAII guard releasing the peer's active conversation slot on drop.
#[derive(Debug)]
pub struct PeerFlightGuard {
    inner: Arc<Mutex<HashSet<[u8; 32]>>>,
    peer_key: [u8; 32],
}

impl Drop for PeerFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.inner.lock() {
            set.remove(&self.peer_key);
        }
    }
}

/// Connects to `addr` via TCP with `timeout_dur`.
pub async fn connect_tcp_with_timeout(
    addr: SocketAddr,
    timeout_dur: Duration,
) -> io::Result<TcpStream> {
    match tokio::time::timeout(timeout_dur, TcpStream::connect(addr)).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("TCP connect to {addr} timed out"),
        )),
    }
}

/// Source of connections for [`serve_tcp_listener`]; tests wrap a real listener to inject errors.
trait Accept {
    type Stream: Send + 'static;
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;
}

impl Accept for TcpListener {
    type Stream = TcpStream;
    fn accept(&self) -> impl Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send {
        TcpListener::accept(self)
    }
}

/// Accepts connections on `listener` until `cancel` is triggered, bounding concurrency with a
/// semaphore of `max_concurrent` permits and waiting for in-flight handlers on shutdown.
///
/// A failed accept (too many open files, an aborted connection, ...) does not end listening: it
/// is logged and the next accept follows after a pause of 5 ms, doubling up to 1 s while errors
/// repeat, as in Go's `net/http` Server.
pub async fn serve_tcp_listener<F, Fut>(
    listener: TcpListener,
    cancel: CancellationToken,
    max_concurrent: usize,
    handler: F,
) where
    F: Fn(TcpStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    serve_accept_loop(
        listener,
        cancel,
        max_concurrent,
        handler,
        ErrorBackoff::default(),
    )
    .await;
}

async fn serve_accept_loop<L, F, Fut>(
    listener: L,
    cancel: CancellationToken,
    max_concurrent: usize,
    handler: F,
    mut backoff: ErrorBackoff,
) where
    L: Accept,
    F: Fn(L::Stream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(max_concurrent.max(1)));
    let handler = Arc::new(handler);
    let mut in_flight = tokio::task::JoinSet::new();

    loop {
        let permit = tokio::select! {
            _ = cancel.cancelled() => break,
            res = permits.clone().acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        let accepted = tokio::select! {
            _ = cancel.cancelled() => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };

        match accepted {
            Ok((stream, addr)) => {
                backoff.reset();
                let handler = Arc::clone(&handler);
                in_flight.spawn(async move {
                    let _permit = permit;
                    handler(stream, addr).await;
                });
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                drop(permit);
            }
            Err(err) => {
                // Unlike `serveTLS` (`exchange.go`), which returns the error, keep listening: such
                // errors are mostly transient. The pause holds no permit.
                drop(permit);
                let pause = backoff.next_pause();
                tracing::warn!(
                    "slušalica: primanje veze nije uspjelo ({err}), ponovno za {pause:?}"
                );
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(pause) => {}
                }
            }
        }

        while in_flight.try_join_next().is_some() {}
    }

    while in_flight.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::backoff::warnings;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Real listener whose next accepts fail with the queued errors first.
    struct FlakyListener {
        inner: TcpListener,
        errors: Arc<Mutex<VecDeque<io::Error>>>,
        /// Number of accepts started.
        calls: Arc<AtomicUsize>,
    }

    impl FlakyListener {
        fn new(inner: TcpListener, errors: impl IntoIterator<Item = io::Error>) -> Self {
            Self {
                inner,
                errors: Arc::new(Mutex::new(errors.into_iter().collect())),
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl Accept for FlakyListener {
        type Stream = TcpStream;
        async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let injected = self.errors.lock().unwrap().pop_front();
            match injected {
                Some(err) => Err(err),
                None => self.inner.accept().await,
            }
        }
    }

    #[test]
    fn serve_tcp_listener_future_stays_send() {
        fn is_send<T: Send>(_: T) {}
        let _ = |listener: TcpListener| {
            is_send(serve_tcp_listener(
                listener,
                CancellationToken::new(),
                1,
                |_stream, _peer| async {},
            ));
        };
    }

    #[tokio::test]
    async fn accept_errors_do_not_stop_listening() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = FlakyListener::new(
            listener,
            [
                io::Error::from_raw_os_error(24), // EMFILE
                io::Error::from_raw_os_error(24),
                io::Error::from(io::ErrorKind::ConnectionAborted),
            ],
        );
        warnings::start();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        // A single permit: if an error kept it, the next connection would never be accepted.
        let serve = tokio::spawn(serve_accept_loop(
            listener,
            cancel.clone(),
            1,
            move |_stream, peer| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(peer);
                }
            },
            ErrorBackoff::default(),
        ));

        let client = TcpStream::connect(addr).await;
        let peer = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("handler not called within 5 s")
            .expect("listening stopped after an accept error");
        assert_eq!(peer, client.unwrap().local_addr().unwrap());
        assert_eq!(warnings::count(), 3, "one warning per error");

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .expect("listener did not stop on cancel")
            .unwrap();
    }

    #[tokio::test]
    async fn cancel_ends_pause_after_accept_error() {
        let listener = FlakyListener::new(
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
            [io::Error::from_raw_os_error(24)],
        );
        warnings::start();
        let errors = Arc::clone(&listener.errors);
        let calls = Arc::clone(&listener.calls);
        let cancel = CancellationToken::new();
        let serve = tokio::spawn(serve_accept_loop(
            listener,
            cancel.clone(),
            4,
            |_stream, _peer| async {},
            // Far longer than the test may run: only cancel can end this pause.
            ErrorBackoff::new(Duration::from_secs(60), Duration::from_secs(60)),
        ));

        tokio::time::timeout(Duration::from_secs(5), async {
            while !errors.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("accept error not reached");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !serve.is_finished(),
            "listening stopped after an accept error"
        );
        assert_eq!(warnings::count(), 1, "one warning per error");
        // Without the pause the loop would already wait in the next accept.
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "accepted again during the pause"
        );

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .expect("cancel did not end the pause")
            .unwrap();
    }

    #[test]
    fn active_peers_enforces_single_slot_per_key() {
        let active = ActivePeers::new();
        let k1 = [1u8; 32];
        let k2 = [2u8; 32];

        let g1 = active.try_acquire(k1).expect("first k1 slot");
        assert!(active.try_acquire(k1).is_none(), "duplicate k1 rejected");
        let g2 = active.try_acquire(k2).expect("different peer allowed");
        assert_eq!(active.len(), 2);

        drop(g1);
        assert_eq!(active.len(), 1);
        assert!(active.try_acquire(k1).is_some());
        drop(g2);
    }

    #[tokio::test]
    async fn coalesced_trigger_batches_burst_and_stops_on_cancel() {
        let trigger = CoalescedTrigger::new(Duration::from_millis(25), Duration::from_secs(60));
        let cancel = CancellationToken::new();

        trigger.notify_change();
        trigger.notify_change();
        trigger.notify_change();

        assert_eq!(trigger.next_wake(&cancel).await, TriggerWake::LocalChange);

        cancel.cancel();
        assert_eq!(trigger.next_wake(&cancel).await, TriggerWake::Cancelled);
    }

    /// Listener without IO that plays a script of accept results, then waits forever, and
    /// records when each accept started.
    struct ScriptedListener {
        script: Mutex<VecDeque<io::Result<()>>>,
        started: Arc<Mutex<Vec<tokio::time::Instant>>>,
    }

    impl Accept for ScriptedListener {
        type Stream = ();
        async fn accept(&self) -> io::Result<((), SocketAddr)> {
            self.started
                .lock()
                .unwrap()
                .push(tokio::time::Instant::now());
            let next = self.script.lock().unwrap().pop_front();
            match next {
                Some(res) => res.map(|()| ((), SocketAddr::from(([127, 0, 0, 1], 4710)))),
                None => std::future::pending().await,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pause_after_accept_errors_doubles_and_starts_over_after_success() {
        let emfile = || Err(io::Error::from_raw_os_error(24));
        let started = Arc::new(Mutex::new(Vec::new()));
        let listener = ScriptedListener {
            script: Mutex::new([emfile(), emfile(), emfile(), Ok(()), emfile()].into()),
            started: Arc::clone(&started),
        };
        warnings::start();
        let cancel = CancellationToken::new();
        let serve = tokio::spawn(serve_accept_loop(
            listener,
            cancel.clone(),
            4,
            |(), _peer| async {},
            ErrorBackoff::default(),
        ));

        tokio::time::sleep(Duration::from_secs(10)).await;
        let started = started.lock().unwrap().clone();
        let gaps: Vec<u128> = started
            .windows(2)
            .map(|w| (w[1] - w[0]).as_millis())
            .collect();
        // 5, 10 and 20 ms after the errors, none after the accepted connection, and 5 ms again
        // after the next error.
        assert_eq!(gaps, [5, 10, 20, 0, 5]);
        assert_eq!(warnings::count(), 4, "one warning per error");

        cancel.cancel();
        serve.await.unwrap();
    }
}
