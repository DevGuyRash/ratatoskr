//! Time values. Decision code receives these as inputs; nothing here reads a clock
//! (the clock lives behind `rtk_env::Clock`).

use serde::{Deserialize, Serialize};

/// A span of time in whole milliseconds.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct DurationMs(u64);

impl DurationMs {
    /// Zero length.
    pub const ZERO: Self = Self(0);

    /// `ms` milliseconds.
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// `s` seconds, saturating at the maximum.
    pub const fn from_secs(s: u64) -> Self {
        Self(s.saturating_mul(1_000))
    }

    /// `m` minutes, saturating at the maximum.
    pub const fn from_mins(m: u64) -> Self {
        Self(m.saturating_mul(60_000))
    }

    /// `h` hours, saturating at the maximum.
    pub const fn from_hours(h: u64) -> Self {
        Self(h.saturating_mul(3_600_000))
    }

    /// `d` days of 24 hours, saturating at the maximum.
    pub const fn from_days(d: u64) -> Self {
        Self(d.saturating_mul(86_400_000))
    }

    /// The length in milliseconds.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Sum, or `None` on overflow.
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Sum, saturating at the maximum.
    pub const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
    }

    /// Difference, saturating at zero.
    pub const fn saturating_sub(self, other: Self) -> Self {
        Self(self.0.saturating_sub(other.0))
    }

    /// Product with a count, or `None` on overflow.
    pub const fn checked_mul(self, n: u64) -> Option<Self> {
        match self.0.checked_mul(n) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// A point in time: milliseconds since the Unix epoch (UTC).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Timestamp(u64);

impl Timestamp {
    /// The Unix epoch.
    pub const UNIX_EPOCH: Self = Self(0);

    /// `ms` milliseconds after the Unix epoch.
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Milliseconds since the Unix epoch.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// `self + d`, or `None` on overflow.
    pub const fn checked_add(self, d: DurationMs) -> Option<Self> {
        match self.0.checked_add(d.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// `self + d`, saturating at the maximum representable time.
    pub const fn saturating_add(self, d: DurationMs) -> Self {
        Self(self.0.saturating_add(d.0))
    }

    /// `self - d`, or `None` before the epoch.
    pub const fn checked_sub(self, d: DurationMs) -> Option<Self> {
        match self.0.checked_sub(d.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Time elapsed from `earlier` to `self`, or `None` if `earlier` is later than `self`.
    pub const fn checked_since(self, earlier: Self) -> Option<DurationMs> {
        match self.0.checked_sub(earlier.0) {
            Some(v) => Some(DurationMs(v)),
            None => None,
        }
    }

    /// Time elapsed from `earlier` to `self`, zero if `earlier` is later than `self`.
    pub const fn saturating_since(self, earlier: Self) -> DurationMs {
        DurationMs(self.0.saturating_sub(earlier.0))
    }

    /// Whether another machine dated this further ahead of `now` than the clocks of two machines may
    /// differ ([`CLOCK_LEAD`](crate::defaults::CLOCK_LEAD)).
    pub const fn is_ahead_of(self, now: Self) -> bool {
        self.0 > now.saturating_add(crate::defaults::CLOCK_LEAD).0
    }

    /// Whether what another machine dated is recent enough to act on at `now`: no older than
    /// `bound`, and not [ahead](Self::is_ahead_of). This is for a date that only says how fresh
    /// something is. It never says which of two states is the newer one, or what was allowed when.
    pub const fn is_fresh(self, now: Self, bound: DurationMs) -> bool {
        !self.is_ahead_of(now) && now.saturating_since(self).0 <= bound.0
    }

    /// The time as an RFC 3339 UTC timestamp with milliseconds, for a person or a feed to read.
    pub fn rfc3339(self) -> String {
        let secs = self.0 / 1_000;
        let rem = secs % 86_400;
        let (year, month, day) = civil_from_days(secs / 86_400);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
            rem / 3_600,
            (rem % 3_600) / 60,
            rem % 60,
            self.0 % 1_000,
        )
    }
}

/// How long a machine has been running, sleep included, and which of its runs that is. Setting the
/// machine's clock changes neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uptime {
    run: [u8; 16],
    ran: DurationMs,
}

impl Uptime {
    /// `ran` since the run named `run` began.
    pub const fn new(run: [u8; 16], ran: DurationMs) -> Self {
        Self { run, ran }
    }

    /// The same run, `by` later.
    #[must_use]
    pub const fn later(self, by: DurationMs) -> Self {
        Self {
            ran: DurationMs(self.ran.0.saturating_add(by.0)),
            ..self
        }
    }

    /// What passed since `earlier`. `None` across a restart of the machine: nothing measured that.
    pub fn since(self, earlier: Self) -> Option<DurationMs> {
        (self.run == earlier.run)
            .then(|| self.ran.0.checked_sub(earlier.ran.0))
            .flatten()
            .map(DurationMs)
    }
}

/// What another machine dated, with what this one needs to tell its age later even where its own
/// clock was set back meanwhile. After a restart of the machine the age is unknown, and it has to be
/// received again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Received {
    at: Timestamp,
    /// How old it was when it came.
    aged: DurationMs,
    up: Uptime,
}

impl Received {
    /// Something dated `at` that came at `now`.
    pub const fn new(at: Timestamp, now: Timestamp, up: Uptime) -> Self {
        Self {
            at,
            aged: now.saturating_since(at),
            up,
        }
    }

    /// Its date.
    pub const fn at(self) -> Timestamp {
        self.at
    }

    /// The time it is at least: what the clock says, or later where more than that has passed since
    /// this came. `None` where that can't be told.
    pub fn time(self, now: Timestamp, up: Uptime) -> Option<Timestamp> {
        let passed = up.since(self.up)?;
        let least = self.at.saturating_add(self.aged).saturating_add(passed);
        Some(now.max(least))
    }

    /// [`Timestamp::is_fresh`], by the clock and by what has passed.
    pub fn is_fresh(self, now: Timestamp, up: Uptime, bound: DurationMs) -> bool {
        !self.at.is_ahead_of(now)
            && self
                .time(now, up)
                .is_some_and(|time| time.saturating_since(self.at).0 <= bound.0)
    }
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Hinnant's `civil_from_days`).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}
