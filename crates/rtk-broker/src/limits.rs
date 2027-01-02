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
    /// A proved session.
    Session(rtk_proto::SessionId),
    /// An org.
    Org(OrgId),
    /// An unauthenticated caller (by network address).
    Address(std::net::IpAddr),
    /// A shared serving budget across addresses and transports (§13.8).
    #[cfg(feature = "gateway-links")]
    Link(rtk_types::LinkId),
    /// A device.
    Device(crate::DeviceAddress),
    /// Whoever adds principals that did not sign for it.
    Adder(PrincipalId),
    /// One signed permission to join, by its digest.
    Permission([u8; 32]),
}

#[derive(Clone, Copy, Debug)]
struct Window {
    started: Timestamp,
    count: u64,
    ends: Timestamp,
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

    /// Consume one event for every `(subject, rate)` pair, all or none. A subject named twice is
    /// charged twice.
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
        let mut charges: HashMap<&Subject, u64> = HashMap::new();
        for (subject, rate) in checks {
            let used = windows
                .get(&(category, subject.clone()))
                .filter(|w| fresh(w, *rate))
                .map_or(0, |w| w.count);
            let charged = charges.entry(subject).or_default();
            if used + *charged >= u64::from(rate.count) {
                return false;
            }
            *charged += 1;
        }
        let missing = checks
            .iter()
            .filter(|(subject, _)| !windows.contains_key(&(category, subject.clone())))
            .count();
        if windows.len() + missing > self.capacity {
            windows.retain(|(_, _), w| now < w.ends);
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
                    ends: now.saturating_add(rtk_types::DurationMs::from_millis(rate.per_ms)),
                });
            if !fresh(window, *rate) {
                *window = Window {
                    started: now,
                    count: 0,
                    ends: now.saturating_add(rtk_types::DurationMs::from_millis(rate.per_ms)),
                };
            }
            window.count += 1;
        }
        true
    }

    /// Reserve before looking up a cursor. A cancelled request keeps its
    /// charge, otherwise disconnecting could defeat the account limit.
    pub(crate) fn reserve_cursor(
        &self,
        session: &crate::session::Session,
        rates: &RateLimits,
        now: Timestamp,
    ) -> Option<impl FnOnce() + '_> {
        let principal = Subject::Principal(session.caller.principal);
        let connection = Subject::Session(session.id);
        let share = |rate| rates.identity_share(session.caller.probationary, rate);
        let checks = [
            (principal, share(rates.refused_cursors)),
            (connection, share(rates.refused_cursors_per_session)),
        ];
        let category = "refused-cursors";
        self.allow(category, &checks, now).then_some(())?;
        Some(move || {
            let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
            for (subject, _) in checks {
                let key = (category, subject);
                // A late successful reply cannot refund a newer window.
                if let Some(window) = windows.get_mut(&key)
                    && window.started <= now
                    && now < window.ends
                {
                    window.count -= 1;
                    if window.count == 0 {
                        windows.remove(&key);
                    }
                }
            }
        })
    }

    /// Reserve one consent attempt and return the prior count atomically across all spaces.
    pub(crate) fn consent_usage(
        &self,
        category: &'static str,
        principal: PrincipalId,
        maximum: u64,
        duration: rtk_types::DurationMs,
        now: Timestamp,
    ) -> Option<u64> {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let key = (category, Subject::Principal(principal));
        if !windows.contains_key(&key) && windows.len() >= self.capacity {
            windows.retain(|_, w| now < w.ends);
            if windows.len() >= self.capacity {
                return None;
            }
        }
        let entry = windows.entry(key).or_insert(Window {
            started: now,
            count: 0,
            ends: now.saturating_add(duration),
        });
        if now >= entry.ends {
            *entry = Window {
                started: now,
                count: 0,
                ends: now.saturating_add(duration),
            };
        }
        if entry.count >= maximum {
            return None;
        }
        let prior = entry.count;
        entry.count += 1;
        Some(prior)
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
        self.allow_principal(
            category,
            (caller.principal, caller.org, caller.probationary),
            rate,
            rates,
            now,
        )
    }

    /// The same check for a principal that is not the caller, with its org and whether it is
    /// probationary.
    pub(crate) fn allow_principal(
        &self,
        category: &'static str,
        (principal, org, probationary): (PrincipalId, OrgId, bool),
        rate: Rate,
        rates: &RateLimits,
        now: Timestamp,
    ) -> bool {
        let checks = rates.shares(Subject::Principal(principal), org, probationary, rate);
        self.allow(category, &checks, now)
    }

    /// Whether `subject` was charged in `category` in a window that still runs.
    pub(crate) fn charged(&self, category: &'static str, subject: Subject, now: Timestamp) -> bool {
        let windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows
            .get(&(category, subject))
            .is_some_and(|window| now < window.ends)
    }
}

impl RateLimits {
    fn identity_share(&self, probationary: bool, rate: Rate) -> Rate {
        if probationary {
            Rate {
                count: rate.count / self.probationary_divisor.max(1),
                ..rate
            }
        } else {
            rate
        }
    }

    /// What one event of `subject`, which belongs to `org`, is counted against: its own share of
    /// `rate`, smaller on probation, and its org's.
    pub(crate) fn shares(
        &self,
        subject: Subject,
        org: OrgId,
        probationary: bool,
        rate: Rate,
    ) -> [(Subject, Rate); 2] {
        let identity = self.identity_share(probationary, rate);
        let org_rate = Rate {
            count: rate.count.saturating_mul(self.org_multiplier.max(1)),
            per_ms: rate.per_ms,
        };
        [(subject, identity), (Subject::Org(org), org_rate)]
    }
}
