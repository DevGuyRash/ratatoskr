//! Rate limits per identity and per org (§13.3): fixed windows in a bounded table.
//!
//! A probationary identity gets the configured divisor's share of each rate; an org's limit is
//! the configured multiple of the identity limit, so one org's flood cannot exhaust another's.
//! The table holds at most `capacity` windows; expired windows are dropped first, and when the
//! table is still full the request is refused rather than the table grown.

use std::collections::HashMap;
use std::sync::Mutex;

use rtk_types::{OrgId, PrincipalId, Timestamp};

use crate::config::{Rate, RateLimits};

/// What a limit is counted against.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Subject {
    /// An identity.
    Principal(PrincipalId),
    /// An org.
    Org(OrgId),
    /// An unauthenticated caller (by network address).
    Address(std::net::IpAddr),
    /// A device.
    Device(rtk_types::DeviceId),
}

#[derive(Clone, Copy, Debug)]
struct Window {
    started: Timestamp,
    count: u32,
}

/// Bounded fixed-window counters.
pub(crate) struct RateLimiter {
    windows: Mutex<HashMap<(&'static str, Subject), Window>>,
    capacity: usize,
}

impl RateLimiter {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    /// Consume one event for every `(subject, rate)` pair, all or none.
    pub(crate) fn allow(
        &self,
        category: &'static str,
        checks: &[(Subject, Rate)],
        now: Timestamp,
    ) -> bool {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = |window: &Window, rate: Rate| {
            now.saturating_since(window.started).as_millis() < rate.per_ms
        };
        for (subject, rate) in checks {
            let used = windows
                .get(&(category, subject.clone()))
                .filter(|w| fresh(w, *rate))
                .map_or(0, |w| w.count);
            if rate.count == 0 || used >= rate.count {
                return false;
            }
        }
        let missing = checks
            .iter()
            .filter(|(subject, _)| !windows.contains_key(&(category, subject.clone())))
            .count();
        if windows.len() + missing > self.capacity {
            windows.retain(|(_, _), w| now.saturating_since(w.started).as_millis() < 86_400_000);
            if windows.len() + missing > self.capacity {
                return false;
            }
        }
        for (subject, rate) in checks {
            let window = windows
                .entry((category, subject.clone()))
                .or_insert(Window {
                    started: now,
                    count: 0,
                });
            if !fresh(window, *rate) {
                *window = Window {
                    started: now,
                    count: 0,
                };
            }
            window.count += 1;
        }
        true
    }

    /// One identity-and-org check (§13.3).
    pub(crate) fn allow_identity(
        &self,
        category: &'static str,
        caller: &crate::context::Caller,
        rate: Rate,
        rates: &RateLimits,
        now: Timestamp,
    ) -> bool {
        let identity = if caller.probationary {
            Rate {
                count: rate.count / rates.probationary_divisor.max(1),
                per_ms: rate.per_ms,
            }
        } else {
            rate
        };
        let org_rate = Rate {
            count: rate.count.saturating_mul(rates.org_multiplier.max(1)),
            per_ms: rate.per_ms,
        };
        self.allow(
            category,
            &[
                (Subject::Principal(caller.principal), identity),
                (Subject::Org(caller.org), org_rate),
            ],
            now,
        )
    }
}
