use crate::{Error, Invalid, Result};
use rtk_types::{DurationMs, MeterAxis, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Host policy limits, not PRD security defaults (the PRD sets no numeric extension
/// budgets). An instance's fuel, wall clock and output are cumulative over a
/// [`BUDGET_WINDOW`]; allocations/handles/memory and concurrency are live gauges;
/// network quotas reset per destination window.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Budget {
    pub fuel: u64,
    pub wall_clock: DurationMs,
    pub memory: u64,
    pub host_allocation: u64,
    pub handles: u32,
    pub output: u64,
    pub concurrency: u32,
    pub external_requests: u64,
    pub external_bytes: u64,
    pub external_window: DurationMs,
}
impl Default for Budget {
    fn default() -> Self {
        Self {
            fuel: 10_000_000,
            wall_clock: DurationMs::from_secs(1),
            memory: 8 * 1024 * 1024,
            host_allocation: 2 * 1024 * 1024,
            handles: 64,
            output: 128 * 1024,
            concurrency: 4,
            external_requests: 16,
            external_bytes: 1024 * 1024,
            external_window: DurationMs::from_secs(60),
        }
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Budgets {
    /// Maximum retained scoped grants, including unconsumed invocation grants.
    pub grants: u32,
    pub invocation: Budget,
    pub instance: Budget,
}
impl Default for Budgets {
    fn default() -> Self {
        Self {
            grants: 4096,
            invocation: Budget::default(),
            instance: Budget {
                fuel: 1_000_000_000,
                wall_clock: DurationMs::from_secs(3600),
                output: 16 * 1024 * 1024,
                ..Budget::default()
            },
        }
    }
}
impl Budgets {
    pub fn validate(&self) -> Result<()> {
        if self.grants > 65536 {
            return Err(Error::Invalid(Invalid::Limits));
        }
        for b in [self.invocation, self.instance] {
            if b.wall_clock == DurationMs::ZERO
                || b.wall_clock.as_millis() > 86_400_000
                || b.external_window == DurationMs::ZERO
                || b.memory > 256 * 1024 * 1024
                || b.host_allocation > 64 * 1024 * 1024
                || b.output > 64 * 1024 * 1024
                || b.handles > 4096
                || b.concurrency > 64
            {
                return Err(Error::Invalid(Invalid::Limits));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub fuel: u64,
    pub wall_clock_ms: u64,
    pub memory: u64,
    pub host_allocation: u64,
    pub handles: u64,
    pub output: u64,
    pub concurrency: u64,
}
impl Usage {
    fn field(&mut self, axis: MeterAxis) -> Option<&mut u64> {
        Some(match axis {
            MeterAxis::Fuel => &mut self.fuel,
            MeterAxis::WallClock => &mut self.wall_clock_ms,
            MeterAxis::LinearMemory => &mut self.memory,
            MeterAxis::HostAllocation => &mut self.host_allocation,
            MeterAxis::Handles => &mut self.handles,
            MeterAxis::Output => &mut self.output,
            MeterAxis::Concurrency => &mut self.concurrency,
            MeterAxis::ExternalRequests => return None,
        })
    }
}
impl Budget {
    fn limit(self, axis: MeterAxis) -> u64 {
        match axis {
            MeterAxis::Fuel => self.fuel,
            MeterAxis::WallClock => self.wall_clock.as_millis(),
            MeterAxis::LinearMemory => self.memory,
            MeterAxis::HostAllocation => self.host_allocation,
            MeterAxis::Handles => u64::from(self.handles),
            MeterAxis::Output => self.output,
            MeterAxis::Concurrency => u64::from(self.concurrency),
            MeterAxis::ExternalRequests => self.external_requests,
        }
    }
}
#[derive(Default)]
struct Window {
    start: Option<Timestamp>,
    count: u64,
    bytes: u64,
}
impl Window {
    fn reset(&mut self, now: Timestamp, duration: DurationMs) {
        if self
            .start
            .is_none_or(|s| now.saturating_since(s) >= duration)
        {
            self.start = Some(now);
            self.count = 0;
            self.bytes = 0;
        }
    }
    fn fits(&self, count: u64, bytes: u64, b: Budget) -> bool {
        count <= b.external_requests.saturating_sub(self.count)
            && bytes <= b.external_bytes.saturating_sub(self.bytes)
    }
}
#[derive(Default)]
pub(crate) struct Account {
    pub usage: Usage,
    windows: BTreeMap<String, Window>,
    since: Option<Timestamp>,
}

/// How long an instance's fuel, wall clock and output last (PRD §16.3). An instance can run for as
/// long as its host does: it goes on after it spent a window, and overruns none.
pub const BUDGET_WINDOW: DurationMs = DurationMs::from_hours(1);

impl Account {
    /// Start a new window where the last one is over. The live gauges are left alone: they track
    /// what is held now.
    pub fn renew(&mut self, now: Timestamp) {
        if self
            .since
            .is_none_or(|since| now.saturating_since(since) >= BUDGET_WINDOW)
        {
            self.restart();
            self.since = Some(now);
        }
    }
    pub fn restart(&mut self) {
        self.usage.fuel = 0;
        self.usage.wall_clock_ms = 0;
        self.usage.output = 0;
        self.since = None;
    }
}
pub(crate) type SharedAccount = Arc<Mutex<Account>>;

pub(crate) struct Meter {
    pub budgets: Budgets,
    pub usage: Usage,
    shared: SharedAccount,
    last: Instant,
    time_finished: bool,
    pub deadline: Instant,
    windows: BTreeMap<String, Window>,
}
impl Meter {
    pub fn new(budgets: Budgets, shared: SharedAccount) -> Result<Self> {
        let now = Instant::now();
        let deadline = now
            .checked_add(Duration::from_millis(
                budgets.invocation.wall_clock.as_millis(),
            ))
            .ok_or(Error::Invalid(Invalid::Limits))?;
        let mut m = Self {
            budgets,
            usage: Usage::default(),
            shared,
            last: now,
            time_finished: false,
            deadline,
            windows: BTreeMap::new(),
        };
        m.charge(MeterAxis::Concurrency, 1)?;
        Ok(m)
    }
    pub fn charge(&mut self, axis: MeterAxis, amount: u64) -> Result<()> {
        let mut s = self.shared.lock().map_err(|_| Error::Host)?;
        let local = self.usage.field(axis).ok_or(Error::Host)?;
        let global = s.usage.field(axis).ok_or(Error::Host)?;
        if amount > self.budgets.invocation.limit(axis).saturating_sub(*local)
            || amount > self.budgets.instance.limit(axis).saturating_sub(*global)
        {
            return Err(Error::budget(axis));
        }
        *local += amount;
        *global += amount;
        Ok(())
    }
    pub fn refund(&mut self, axis: MeterAxis, amount: u64) {
        let Some(local) = self.usage.field(axis) else {
            return;
        };
        let amount = amount.min(*local);
        *local -= amount;
        let mut s = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(global) = s.usage.field(axis) {
            *global = global.saturating_sub(amount);
        }
    }
    /// Move a successfully committed state allocation to the instance owner.
    pub fn retain_allocation(&mut self, bytes: u64) -> Result<()> {
        self.usage.host_allocation = self
            .usage
            .host_allocation
            .checked_sub(bytes)
            .ok_or(Error::Host)?;
        Ok(())
    }
    pub fn release_retained(&self, bytes: u64) -> Result<()> {
        let mut account = self.shared.lock().map_err(|_| Error::Host)?;
        account.usage.host_allocation = account
            .usage
            .host_allocation
            .checked_sub(bytes)
            .ok_or(Error::Host)?;
        Ok(())
    }
    pub fn check_time(&mut self) -> Result<()> {
        let now = Instant::now();
        let ms = now
            .duration_since(self.last)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let mut shared = self.shared.lock().map_err(|_| Error::Host)?;
        self.usage.wall_clock_ms = self.usage.wall_clock_ms.saturating_add(ms);
        shared.usage.wall_clock_ms = shared.usage.wall_clock_ms.saturating_add(ms);
        self.last += Duration::from_millis(ms);
        if now >= self.deadline
            || self.usage.wall_clock_ms >= self.budgets.invocation.wall_clock.as_millis()
            || shared.usage.wall_clock_ms >= self.budgets.instance.wall_clock.as_millis()
        {
            return Err(Error::budget(MeterAxis::WallClock));
        }
        Ok(())
    }
    /// Round the final fraction UP once, so repeated tiny invocations cannot
    /// escape the aggregate instance wall-clock budget.
    pub fn finish_time(&mut self) -> Result<()> {
        let result = self.check_time();
        let now = Instant::now();
        let fraction = now
            .duration_since(self.last)
            .as_nanos()
            .div_ceil(1_000_000)
            .min(u128::from(u64::MAX)) as u64;
        let mut shared = self.shared.lock().map_err(|_| Error::Host)?;
        self.usage.wall_clock_ms = self.usage.wall_clock_ms.saturating_add(fraction);
        shared.usage.wall_clock_ms = shared.usage.wall_clock_ms.saturating_add(fraction);
        self.last = now;
        self.time_finished = true;
        result?;
        if self.usage.wall_clock_ms > self.budgets.invocation.wall_clock.as_millis()
            || shared.usage.wall_clock_ms > self.budgets.instance.wall_clock.as_millis()
        {
            return Err(Error::budget(MeterAxis::WallClock));
        }
        Ok(())
    }
    pub fn fuel_grant(&mut self, wanted: u64, need: u64) -> Result<u64> {
        self.check_time()?;
        let global = self.shared.lock().map_err(|_| Error::Host)?.usage.fuel;
        let available = self
            .budgets
            .invocation
            .fuel
            .saturating_sub(self.usage.fuel)
            .min(self.budgets.instance.fuel.saturating_sub(global));
        let amount = wanted.max(need).min(available);
        if amount < need.max(1) {
            return Err(Error::budget(MeterAxis::Fuel));
        }
        self.charge(MeterAxis::Fuel, amount)?;
        Ok(amount)
    }
    /// Reserve worst-case response bytes before sending; refund only known unused bytes.
    pub fn external(
        &mut self,
        destination: &str,
        count: u64,
        bytes: u64,
        now: Timestamp,
    ) -> Result<()> {
        let mut s = self.shared.lock().map_err(|_| Error::Host)?;
        s.windows.retain(|_, w| {
            w.start.is_some_and(|start| {
                now.saturating_since(start) < self.budgets.instance.external_window
            })
        });
        if s.windows.len() >= 64 && !s.windows.contains_key(destination) {
            return Err(Error::budget(MeterAxis::ExternalRequests));
        }
        let local = self.windows.entry(destination.to_owned()).or_default();
        let global = s.windows.entry(destination.to_owned()).or_default();
        local.reset(now, self.budgets.invocation.external_window);
        global.reset(now, self.budgets.instance.external_window);
        if !local.fits(count, bytes, self.budgets.invocation)
            || !global.fits(count, bytes, self.budgets.instance)
        {
            return Err(Error::budget(MeterAxis::ExternalRequests));
        }
        local.count += count;
        local.bytes += bytes;
        global.count += count;
        global.bytes += bytes;
        Ok(())
    }
}
impl Drop for Meter {
    fn drop(&mut self) {
        if !self.time_finished {
            let extra = Instant::now()
                .duration_since(self.last)
                .as_nanos()
                .div_ceil(1_000_000)
                .min(u128::from(u64::MAX)) as u64;
            let mut account = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            account.usage.wall_clock_ms = account.usage.wall_clock_ms.saturating_add(extra);
        }
        for axis in [
            MeterAxis::LinearMemory,
            MeterAxis::HostAllocation,
            MeterAxis::Handles,
            MeterAxis::Concurrency,
        ] {
            let n = self.usage.field(axis).copied().unwrap_or(0);
            self.refund(axis, n);
        }
    }
}
