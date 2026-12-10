use std::time::Duration;

/// First pause after a failed accept or receive (Go `net/http` Server uses the same).
const FIRST_PAUSE: Duration = Duration::from_millis(5);

/// Longest pause between consecutive failed accepts or receives (as in Go `net/http` Server).
const MAX_PAUSE: Duration = Duration::from_secs(1);

/// Pause before a listening loop tries again after an error, as in Go's `net/http` Server: starts
/// at `first`, doubles with each consecutive error up to `max`, and starts over after a success.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ErrorBackoff {
    first: Duration,
    max: Duration,
    /// Pause after the last error; zero when the last accept or receive succeeded.
    last: Duration,
}

impl Default for ErrorBackoff {
    fn default() -> Self {
        Self::new(FIRST_PAUSE, MAX_PAUSE)
    }
}

impl ErrorBackoff {
    pub(crate) const fn new(first: Duration, max: Duration) -> Self {
        Self {
            first,
            max,
            last: Duration::ZERO,
        }
    }

    /// Starts over after a successful accept or receive.
    pub(crate) fn reset(&mut self) {
        self.last = Duration::ZERO;
    }

    /// Returns the pause after one more consecutive error.
    pub(crate) fn next_pause(&mut self) -> Duration {
        let next = if self.last.is_zero() {
            self.first
        } else {
            self.last.saturating_mul(2)
        };
        self.last = next.min(self.max);
        self.last
    }
}

/// Counts `WARN` events per thread, so tests can check that a loop logged.
///
/// The counter is the global subscriber of the test binary. A scoped one (`set_default`) can miss
/// events: tracing caches per callsite whether anyone listens, and a test thread without a
/// subscriber that reaches the same `warn!` first can switch it off for all threads.
#[cfg(test)]
pub(crate) mod warnings {
    use std::cell::Cell;
    use std::sync::Once;

    use tracing::{Event, Level, Metadata, span};

    thread_local! {
        static WARNINGS: Cell<usize> = const { Cell::new(0) };
    }

    /// Starts counting `WARN` events emitted on the current thread from zero.
    pub(crate) fn start() {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            tracing::subscriber::set_global_default(WarnCounter)
                .expect("no other global tracing subscriber in tests");
        });
        WARNINGS.with(|n| n.set(0));
    }

    /// Returns the number of `WARN` events emitted on the current thread since [`start`].
    pub(crate) fn count() -> usize {
        WARNINGS.with(Cell::get)
    }

    struct WarnCounter;

    impl tracing::Subscriber for WarnCounter {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, event: &Event<'_>) {
            if *event.metadata().level() == Level::WARN {
                let _ = WARNINGS.try_with(|n| n.set(n.get() + 1));
            }
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_backoff_doubles_up_to_cap_and_resets_after_success() {
        let mut b = ErrorBackoff::default();
        let ms: Vec<u128> = (0..10).map(|_| b.next_pause().as_millis()).collect();
        assert_eq!(ms, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);

        b.reset();
        assert_eq!(b.next_pause(), Duration::from_millis(5));
        assert_eq!(b.next_pause(), Duration::from_millis(10));
    }
}
