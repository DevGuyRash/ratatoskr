//! Time as an injected input. Drivers read time only through a [`Clock`]; decision code
//! takes the resulting `Timestamp` as an argument.

use rtk_types::{DurationMs, Timestamp};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// A source of the current time.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> Timestamp;
}

/// The operating system's wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    /// Milliseconds since the Unix epoch; a clock set before the epoch reads as the epoch.
    fn now(&self) -> Timestamp {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        // Process journeys (§15.4) must keep elapsed time across exec,
        // including replacement of every peer and the ordering service.
        #[cfg(feature = "test-clock")]
        let ms = ms.saturating_add(Self::test_elapsed().as_millis());
        Timestamp::from_millis(ms)
    }
}

#[cfg(feature = "test-clock")]
impl SystemClock {
    /// Process-test offset for drivers that also need to interoperate
    /// with a library that reads the operating system clock (§15.4).
    pub fn test_elapsed() -> DurationMs {
        static OFFSET: std::sync::OnceLock<DurationMs> = std::sync::OnceLock::new();
        *OFFSET.get_or_init(|| {
            DurationMs::from_millis(
                std::env::var("RTK_TEST_ELAPSED_MS")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_default(),
            )
        })
    }
}

/// A clock that moves only when told to. Clones share the same time, so a test can hand one
/// clone to the code under test and advance another.
#[derive(Clone, Debug, Default)]
pub struct ManualClock {
    ms: Arc<AtomicU64>,
}

impl ManualClock {
    /// A clock reading `start`.
    pub fn new(start: Timestamp) -> Self {
        Self {
            ms: Arc::new(AtomicU64::new(start.as_millis())),
        }
    }

    /// Moves time forward by `by`, saturating at the maximum, and returns the new time.
    pub fn advance(&self, by: DurationMs) -> Timestamp {
        let step = |ms: u64| ms.saturating_add(by.as_millis());
        // The closure always returns `Some`, so the update cannot fail.
        let previous = match self
            .ms
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |ms| Some(step(ms)))
        {
            Ok(prev) | Err(prev) => prev,
        };
        Timestamp::from_millis(step(previous))
    }

    /// Sets the time, forward or backward (for skew scenarios).
    pub fn set(&self, to: Timestamp) {
        self.ms.store(to.as_millis(), Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.ms.load(Ordering::SeqCst))
    }
}
