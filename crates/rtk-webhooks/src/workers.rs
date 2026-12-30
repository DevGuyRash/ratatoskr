//! A bounded webhook pool, separate from the sequencer's work. No waiting queue or detached
//! tasks: callers get `overloaded` and leave work in their durable outbox until a later tick.
use crate::{Error, Result};
use rtk_types::{DurationMs, PrincipalId, RegistrationId, Timestamp};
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
    sinks: BTreeMap<RegistrationId, Sink>,
    origins: BTreeMap<RegistrationId, RegistrationId>,
    registrants: BTreeMap<PrincipalId, usize>,
}
#[derive(Clone)]
pub struct Workers {
    inner: Arc<Mutex<State>>,
    limits: WorkerLimits,
}
impl Workers {
    /// Observe a sink's cooldown without taking a permit or changing its rate window.
    pub fn breaker_open(&self, id: RegistrationId, now: Timestamp) -> bool {
        self.inner.lock().is_ok_and(|state| {
            state
                .sinks
                .get(state.origins.get(&id).unwrap_or(&id))
                .and_then(|sink| sink.open_until)
                .is_some_and(|until| now < until)
        })
    }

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
    /// Registrations on the same origin share a rate window and breaker.
    pub fn acquire_sink(
        &self,
        config: &crate::registration::Config,
        now: Timestamp,
    ) -> Result<Permit> {
        let target = crate::registration::https(&config.sink_url)?;
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&rtk_crypto::sha256(target.origin().as_str().as_bytes())[..16]);
        let key = RegistrationId::from_bytes(bytes);
        let permit = self.acquire(key, config.registrant, now)?;
        let mut state = self
            .inner
            .lock()
            .map_err(|_| Error::overloaded("webhook pool unavailable"))?;
        if state.origins.len() >= self.limits.max_sinks && !state.origins.contains_key(&config.id) {
            let State { origins, sinks, .. } = &mut *state;
            origins.retain(|_, key| sinks.contains_key(key));
            if origins.len() >= self.limits.max_sinks {
                origins.pop_first();
            }
        }
        state.origins.insert(config.id, key);
        Ok(permit)
    }

    pub fn acquire(
        &self,
        sink: RegistrationId,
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
        if !state.sinks.contains_key(&sink) && state.sinks.len() >= self.limits.max_sinks {
            // Preserve live reservations, rate windows and open breakers. Idle registrations
            // need no slot forever, including registrations removed from the authority store.
            state.sinks.retain(|_, entry| {
                entry.active > 0
                    || entry.open_until.is_some_and(|until| now < until)
                    || now.saturating_since(entry.window) < DurationMs::from_mins(1)
            });
            if state.sinks.len() >= self.limits.max_sinks {
                return Err(Error::overloaded("webhook sink limit"));
            }
        }
        let entry = state.sinks.entry(sink).or_default();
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
            sink,
            registrant,
            completed: false,
        })
    }
}
/// A worker reservation. Cancellation releases capacity without changing sink health.
pub struct Permit {
    pool: Workers,
    sink: RegistrationId,
    registrant: PrincipalId,
    completed: bool,
}
impl Permit {
    pub fn complete(mut self, healthy: bool, now: Timestamp) {
        self.finish(Some(healthy), now);
    }
    fn finish(&mut self, healthy: Option<bool>, now: Timestamp) {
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
                if healthy == Some(true) {
                    entry.failures = 0;
                    entry.open_until = None;
                } else if healthy == Some(false) {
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
        self.finish(None, Timestamp::from_millis(0));
    }
}

pub(crate) fn sink_health(
    response: &core::result::Result<rtk_net::HttpResponse, rtk_net::Error>,
) -> Option<bool> {
    match response {
        Ok(response) => Some(response.status.is_success()),
        Err(error) => error
            .response_status
            .map(|s| (200..300).contains(&s))
            .or_else(|| {
                use rtk_net::ErrorKind;
                matches!(
                    error.kind,
                    ErrorKind::Dns
                        | ErrorKind::Connect
                        | ErrorKind::Tls
                        | ErrorKind::Deadline
                        | ErrorKind::Transport
                )
                .then_some(false)
            }),
    }
}
