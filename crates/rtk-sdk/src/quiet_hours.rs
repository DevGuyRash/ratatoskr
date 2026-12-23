//! This principal's quiet hours (PRD §11.2). The home broker computes wake grants from them, so
//! they are disclosed to it, and it keeps one choice for the principal: the latest any of its
//! devices made. This endpoint applies the choice made here as well, whatever the broker granted.
//! It never takes one from the broker, which could otherwise lift the hours it is told to keep.
use std::time::Duration;

use rtk_broker::wire::{AuthorityAck, QuietHoursCurrent, QuietHoursRead, QuietHoursSubmit};
use rtk_types::{DurationMs, HasOutcome, Outcome, QuietHours, Timestamp, WakeLevel};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result};

const KEY: &[u8] = b"quiet-hours";
const WAIT: Duration = Duration::from_secs(30);

/// The choice made at this endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Choice {
    at: Timestamp,
    hours: Option<QuietHours>,
    /// Nothing is left to tell the broker: it took this choice, or holds a later one.
    settled: bool,
}

/// What the broker applies to this principal's wakes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokerQuietHours {
    /// It could not be asked.
    Unknown,
    /// These hours, or none.
    Applied(Option<QuietHours>),
}

/// The quiet hours in force for this principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietHoursView {
    /// What this device applies: the choice made here.
    pub hours: Option<QuietHours>,
    /// What the broker applies: the latest choice of any of the principal's devices.
    pub broker: BrokerQuietHours,
}

fn choice(ctx: &Ctx<'_>) -> Result<Option<Choice>> {
    ctx.tx.get(kind::SINGLETON, KEY)
}

/// The highest wake this endpoint's own quiet hours let through now.
pub(crate) fn ceiling(ctx: &Ctx<'_>) -> Result<WakeLevel> {
    Ok(rtk_wake::quiet_hours_ceiling(hours(ctx)?.as_ref(), ctx.now))
}
/// The quiet hours in force here.
pub(crate) fn hours(ctx: &Ctx<'_>) -> Result<Option<QuietHours>> {
    Ok(choice(ctx)?.and_then(|choice| choice.hours))
}

impl Endpoint {
    /// Choose this principal's quiet hours, or none. They hold here at once; the broker takes
    /// them with [`publish_quiet_hours`](Self::publish_quiet_hours).
    pub async fn set_quiet_hours(&self, hours: Option<QuietHours>) -> Result<()> {
        self.choose_quiet_hours(hours, None).await
    }

    /// Record a choice, dated after `after` when the broker holds one from then.
    async fn choose_quiet_hours(
        &self,
        hours: Option<QuietHours>,
        after: Option<Timestamp>,
    ) -> Result<()> {
        if hours.is_some_and(|hours| !hours.is_valid()) {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            // The latest choice stands at the broker. This one is, also when it repeats what
            // this device chose before: another device may have chosen in between.
            let last = choice(ctx)?.map(|choice| choice.at).max(after);
            let at = last.map_or(ctx.now, |last| {
                ctx.now.max(last.saturating_add(DurationMs::from_millis(1)))
            });
            let choice = Choice {
                at,
                hours,
                settled: false,
            };
            ctx.tx.put(kind::SINGLETON, KEY, &choice)?;
            // Members who were shown the old ones see these.
            crate::availability::refresh(ctx)
        })
        .await
    }

    /// Choose quiet hours and give them to the broker now. A clock of this device that runs
    /// behind another's does not lose to it.
    pub async fn set_and_publish_quiet_hours(
        &self,
        client: &BrokerClient,
        hours: Option<QuietHours>,
    ) -> Result<()> {
        self.set_quiet_hours(hours).await?;
        if self.submit_quiet_hours(client).await? {
            return Ok(());
        }
        let current: QuietHoursCurrent = client.request(&QuietHoursRead {}, WAIT).await?;
        self.choose_quiet_hours(hours, current.choice.map(|choice| choice.at))
            .await?;
        if self.submit_quiet_hours(client).await? {
            Ok(())
        } else {
            Err(Outcome::PolicyInputStale.into())
        }
    }

    /// Give the broker the choice made here if it was not told yet: one made while it was away.
    pub async fn publish_quiet_hours(&self, client: &BrokerClient) -> Result<()> {
        self.submit_quiet_hours(client).await.map(|_| ())
    }

    /// Whether the broker took the choice made here, or already had it. One that another device
    /// overtook is settled: the broker holds the later one.
    async fn submit_quiet_hours(&self, client: &BrokerClient) -> Result<bool> {
        let Some(open) = self
            .run(|ctx| choice(ctx))
            .await?
            .filter(|choice| !choice.settled)
        else {
            return Ok(true);
        };
        let submit = QuietHoursSubmit {
            at: open.at,
            hours: open.hours,
        };
        let taken = match client.request::<_, AuthorityAck>(&submit, WAIT).await {
            Ok(_) => true,
            Err(error) if error.outcome() == Outcome::PolicyInputStale => false,
            Err(error) => return Err(error),
        };
        self.run(move |ctx| {
            // A choice made meanwhile still has to go out.
            if choice(ctx)? == Some(open) {
                let settled = Choice {
                    settled: true,
                    ..open
                };
                ctx.tx.put(kind::SINGLETON, KEY, &settled)?;
            }
            Ok(())
        })
        .await?;
        Ok(taken)
    }

    /// The quiet hours this device applies. The broker is not asked.
    pub async fn quiet_hours(&self) -> Result<QuietHoursView> {
        let hours = self.run(|ctx| choice(ctx)).await?.and_then(|c| c.hours);
        Ok(QuietHoursView {
            hours,
            broker: BrokerQuietHours::Unknown,
        })
    }

    /// The quiet hours this device applies and the ones the broker does.
    pub async fn quiet_hours_at(&self, client: &BrokerClient) -> Result<QuietHoursView> {
        let mut view = self.quiet_hours().await?;
        let current: QuietHoursCurrent = client.request(&QuietHoursRead {}, WAIT).await?;
        view.broker = BrokerQuietHours::Applied(current.choice.and_then(|choice| choice.hours));
        Ok(view)
    }
}
