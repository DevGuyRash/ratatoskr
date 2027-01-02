//! Time as an injected input. Drivers read time only through a [`Clock`]; decision code
//! takes the resulting `Timestamp` as an argument.

use rtk_types::{DurationMs, Timestamp, Uptime};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// A source of the current time.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> Timestamp;

    /// How long this machine has been running, for an age that must not shrink when the clock is set
    /// back.
    fn uptime(&self) -> Uptime {
        system_uptime()
    }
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

fn system_uptime() -> Uptime {
    let up = machine_uptime().unwrap_or_else(process_uptime);
    #[cfg(feature = "test-clock")]
    let up = up.later(SystemClock::test_elapsed());
    up
}

/// The run and the uptime the kernel states. Linux counts sleep in this clock.
#[cfg(target_os = "linux")]
fn machine_uptime() -> Option<Uptime> {
    static BOOT: std::sync::OnceLock<Option<[u8; 16]>> = std::sync::OnceLock::new();
    let boot = (*BOOT.get_or_init(|| {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let id = id.trim().replace('-', "");
        u128::from_str_radix(&id, 16).ok().map(u128::to_be_bytes)
    }))?;
    let ran = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    let ms = u64::try_from(ran.tv_sec).ok()?.checked_mul(1_000)?
        + u64::try_from(ran.tv_nsec).ok()? / 1_000_000;
    Some(Uptime::new(boot, DurationMs::from_millis(ms)))
}

#[cfg(not(target_os = "linux"))]
const fn machine_uptime() -> Option<Uptime> {
    None
}

/// Where the machine's own run can't be told, each process is one: after a restart of the program,
/// what was received before counts as of unknown age.
fn process_uptime() -> Uptime {
    static START: std::sync::OnceLock<([u8; 16], std::time::Instant)> = std::sync::OnceLock::new();
    let (run, start) = START.get_or_init(|| {
        let began = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let run = (began << 32) | u128::from(std::process::id());
        (run.to_be_bytes(), std::time::Instant::now())
    });
    let ran = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Uptime::new(*run, DurationMs::from_millis(ran))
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
    up: Arc<AtomicU64>,
    run: Arc<AtomicU64>,
}

impl ManualClock {
    /// A clock reading `start`, of a machine that has run since the epoch.
    pub fn new(start: Timestamp) -> Self {
        Self {
            ms: Arc::new(AtomicU64::new(start.as_millis())),
            up: Arc::new(AtomicU64::new(start.as_millis())),
            run: Arc::default(),
        }
    }

    /// Lets `by` pass, saturating at the maximum, and returns the new time.
    pub fn advance(&self, by: DurationMs) -> Timestamp {
        let step = |ms: u64| ms.saturating_add(by.as_millis());
        let add = |of: &AtomicU64| {
            // The closure always returns `Some`, so the update cannot fail.
            match of.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |ms| Some(step(ms))) {
                Ok(prev) | Err(prev) => prev,
            }
        };
        add(&self.up);
        Timestamp::from_millis(step(add(&self.ms)))
    }

    /// Sets the time, forward or backward (for skew scenarios). Nothing passes by it.
    pub fn set(&self, to: Timestamp) {
        self.ms.store(to.as_millis(), Ordering::SeqCst);
    }

    /// Starts the machine again at the same time.
    pub fn restart(&self) {
        self.run.fetch_add(1, Ordering::SeqCst);
        self.up.store(0, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.ms.load(Ordering::SeqCst))
    }

    fn uptime(&self) -> Uptime {
        let run = u128::from(self.run.load(Ordering::SeqCst)).to_be_bytes();
        let ran = DurationMs::from_millis(self.up.load(Ordering::SeqCst));
        Uptime::new(run, ran)
    }
}
