//! A bounded webhook pool, separate from the sequencer's work. No waiting queue or detached
//! tasks: callers get `overloaded` and leave work in their durable outbox until a later tick.
use crate::{Error, Result};
use rtk_net::Origin;
use rtk_types::{DurationMs, PrincipalId, Timestamp};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug)]
pub struct WorkerLimits {
    pub total: usize,
    pub per_sink: usize,
    pub per_registrant: usize,
    pub max_sinks: usize,
    pub requests_per_minute: u32,
    pub breaker_failures: u32,
    pub breaker_cooldown: DurationMs,
}
#[derive(Default)]
struct Sink {
    active: usize,
    failures: u32,
    open_until: Option<Timestamp>,
    window: Timestamp,
    requests: u32,
}
#[derive(Default)]
struct State {
    active: usize,
    sinks: BTreeMap<Origin, Sink>,
    registrants: BTreeMap<PrincipalId, usize>,
}
#[derive(Clone)]
pub struct Workers {
    inner: Arc<Mutex<State>>,
    limits: WorkerLimits,
}
impl Workers {
    pub fn new(limits: WorkerLimits) -> Result<Self> {
        if limits.total == 0
            || limits.per_sink == 0
            || limits.per_registrant == 0
            || limits.max_sinks == 0
            || limits.requests_per_minute == 0
            || limits.breaker_failures == 0
            || limits.breaker_cooldown == DurationMs::ZERO
        {
            return Err(Error::malformed("worker limits"));
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(State::default())),
            limits,
        })
    }
    pub fn acquire(
        &self,
        sink: &Origin,
        registrant: PrincipalId,
        now: Timestamp,
    ) -> Result<Permit> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| Error::overloaded("webhook pool unavailable"))?;
        if state.active >= self.limits.total
            || state.registrants.get(&registrant).copied().unwrap_or(0)
                >= self.limits.per_registrant
        {
            return Err(Error::overloaded("webhook worker limit"));
        }
        if !state.sinks.contains_key(sink) && state.sinks.len() >= self.limits.max_sinks {
            return Err(Error::overloaded("webhook sink limit"));
        }
        let entry = state.sinks.entry(sink.clone()).or_default();
        if now < entry.window {
            return Err(Error::policy("clock regressed"));
        }
        if entry.active >= self.limits.per_sink
            || entry
                .open_until
                .is_some_and(|until| now < until || entry.active > 0)
        {
            return Err(Error::overloaded("sink breaker or concurrency limit"));
        }
        if now.saturating_since(entry.window) >= DurationMs::from_mins(1) {
            entry.window = now;
            entry.requests = 0;
        }
        if entry.requests >= self.limits.requests_per_minute {
            return Err(Error::overloaded("sink rate limit"));
        }
        entry.active += 1;
        entry.requests += 1;
        state.active += 1;
        *state.registrants.entry(registrant).or_default() += 1;
        Ok(Permit {
            pool: self.clone(),
            sink: sink.clone(),
            registrant,
            started: now,
            completed: false,
        })
    }
    pub fn breaker_open(&self, sink: &Origin, now: Timestamp) -> Result<bool> {
        let state = self
            .inner
            .lock()
            .map_err(|_| Error::overloaded("webhook pool unavailable"))?;
        Ok(state
            .sinks
            .get(sink)
            .is_some_and(|s| s.open_until.is_some_and(|until| now < until)))
    }
    /// Remove an idle sink only when its registrations have been removed. A live breaker cannot
    /// be reset by a registrant making another registration for the same origin.
    pub fn forget_removed_sink(&self, sink: &Origin) -> Result<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| Error::overloaded("webhook pool unavailable"))?;
        if state.sinks.get(sink).is_some_and(|s| s.active != 0) {
            return Err(Error::overloaded("sink in flight"));
        }
        state.sinks.remove(sink);
        Ok(())
    }
}
/// A worker reservation. Cancellation releases it and counts a conservative breaker failure.
pub struct Permit {
    pool: Workers,
    sink: Origin,
    registrant: PrincipalId,
    started: Timestamp,
    completed: bool,
}
impl Permit {
    pub fn complete(mut self, healthy: bool, now: Timestamp) {
        self.finish(healthy, now);
    }
    fn finish(&mut self, healthy: bool, now: Timestamp) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Ok(mut state) = self.pool.inner.lock() {
            state.active = state.active.saturating_sub(1);
            if let Some(count) = state.registrants.get_mut(&self.registrant) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.registrants.remove(&self.registrant);
                }
            }
            if let Some(entry) = state.sinks.get_mut(&self.sink) {
                entry.active = entry.active.saturating_sub(1);
                if healthy {
                    entry.failures = 0;
                    entry.open_until = None;
                } else {
                    entry.failures = entry.failures.saturating_add(1);
                    if entry.failures >= self.pool.limits.breaker_failures {
                        entry.open_until =
                            Some(now.saturating_add(self.pool.limits.breaker_cooldown));
                    }
                }
            }
        }
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.finish(false, self.started);
    }
}
