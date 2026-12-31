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
    /// The broker may take it only where it tightens the hours in force there.
    tighten: bool,
    /// The date of the broker's choice that this device last knew of when it made this one.
    seen: Option<Timestamp>,
    /// The broker refused the date: a clock that ran ahead gave it, so it does not tell whether
    /// this choice came before or after another device's.
    misdated: bool,
    /// Nothing is left to tell the broker: it took this choice, or holds one that stands.
    settled: bool,
}

/// The most recent device choice acknowledged by the broker, including an explicit clear.
/// The broker cannot create this sealed note or choose its contents.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct SharedHours {
    at: Timestamp,
    hours: Option<QuietHours>,
}

const SHARED: &[u8] = b"shared-quiet-hours";

pub(crate) fn shared(ctx: &Ctx<'_>) -> Result<Option<SharedHours>> {
    ctx.tx.get(kind::SINGLETON, SHARED)
}

pub(crate) fn hear(ctx: &mut Ctx<'_>, update: SharedHours) -> Result<bool> {
    if update.hours.is_some_and(|hours| !hours.is_valid()) {
        return Err(Outcome::Malformed.into());
    }
    if shared(ctx)?.is_some_and(|old| old.at >= update.at) {
        return Ok(false);
    }
    ctx.tx.put(kind::SINGLETON, SHARED, &update)?;
    if choice(ctx)?.is_none_or(|old| old.settled || old.at <= update.at || old.misdated) {
        let next = Choice {
            at: update.at,
            hours: update.hours,
            tighten: false,
            seen: Some(update.at),
            misdated: false,
            settled: true,
        };
        ctx.tx.put(kind::SINGLETON, KEY, &next)?;
        crate::availability::refresh(ctx)?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Consent,
            "applied newer quiet hours from another device"
        );
    }
    Ok(true)
}

/// Where the hours just chosen hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietHoursReach {
    /// Here and at the broker.
    Broker,
    /// Here alone: this device's clock runs so far ahead that the broker refused the date. It is
    /// told again once the clock is right, unless it holds another device's choice by then.
    ClockAhead,
}

/// What the broker made of a choice.
enum Answer {
    Took,
    HoldsLater,
    ClockAhead,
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

/// The date of a choice made now that follows the one of `seen`, whose device's clock may run
/// ahead of this one's.
fn dated_after(seen: Option<Timestamp>, now: Timestamp) -> Timestamp {
    seen.map_or(now, |seen| {
        now.max(seen.saturating_add(DurationMs::from_millis(1)))
    })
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
        self.choose_quiet_hours(hours, None, false).await
    }

    /// Record a choice, dated after `after`, the date of the one the broker holds.
    async fn choose_quiet_hours(
        &self,
        hours: Option<QuietHours>,
        after: Option<Timestamp>,
        tighten: bool,
    ) -> Result<()> {
        if hours.is_some_and(|hours| !hours.is_valid()) {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let held = choice(ctx)?;
            let old = held.and_then(|held| held.hours);
            if tighten && !rtk_wake::quiet_hours_tighten(old.as_ref(), hours.as_ref()) {
                return Err(Outcome::PolicyDenied.into());
            }
            // The latest choice stands at the broker. This one is, also when it repeats what
            // this device chose before: another device may have chosen in between. A date the
            // broker never took does not count: a clock that ran ahead then would date every
            // later choice ahead as well.
            let known = held.and_then(|held| {
                if held.settled {
                    Some(held.at)
                } else {
                    held.seen
                }
            });
            let seen = after.or(known);
            let choice = Choice {
                at: dated_after(seen, ctx.now),
                hours,
                tighten,
                seen,
                misdated: false,
                settled: false,
            };
            ctx.tx.put(kind::SINGLETON, KEY, &choice)?;
            // Members who were shown the old ones see these.
            crate::availability::refresh(ctx)
        })
        .await
    }

    /// Choose quiet hours and give them to the broker now. They hold here also when the broker
    /// could not be told.
    pub async fn set_and_publish_quiet_hours(
        &self,
        client: &BrokerClient,
        hours: Option<QuietHours>,
    ) -> Result<QuietHoursReach> {
        self.choose_at_broker(client, hours, false).await
    }

    /// As [`set_and_publish_quiet_hours`](Self::set_and_publish_quiet_hours), for hours that let
    /// no wake through that the ones in force hold back, here or at the broker. Others are
    /// `policy-denied`, also when the stricter ones are set at this moment (§12.9).
    pub async fn tighten_quiet_hours(
        &self,
        client: &BrokerClient,
        hours: Option<QuietHours>,
    ) -> Result<QuietHoursReach> {
        self.choose_at_broker(client, hours, true).await
    }

    async fn choose_at_broker(
        &self,
        client: &BrokerClient,
        hours: Option<QuietHours>,
        tighten: bool,
    ) -> Result<QuietHoursReach> {
        // Another device may choose between the question and the submission, so once more.
        for _ in 0..2 {
            // This device's clock may run behind the one that dated the choice in force.
            let current = match client.request(&QuietHoursRead {}, WAIT).await {
                Ok(QuietHoursCurrent { choice }) => choice,
                Err(error) => {
                    // What tightens is not known without the broker.
                    if !tighten {
                        self.set_quiet_hours(hours).await?;
                    }
                    return Err(error);
                }
            };
            let applied = current.and_then(|choice| choice.hours);
            if tighten && !rtk_wake::quiet_hours_tighten(applied.as_ref(), hours.as_ref()) {
                return Err(Outcome::PolicyDenied.into());
            }
            let after = current.map(|choice| choice.at);
            self.choose_quiet_hours(hours, after, tighten).await?;
            match self.submit_quiet_hours(client).await? {
                Answer::Took => return Ok(QuietHoursReach::Broker),
                Answer::ClockAhead => return Ok(QuietHoursReach::ClockAhead),
                Answer::HoldsLater => {}
            }
        }
        Err(Outcome::PolicyInputStale.into())
    }

    /// Give the broker the choice made here if it was not told yet: one made while it was away,
    /// or while this device's clock ran ahead.
    pub async fn publish_quiet_hours(&self, client: &BrokerClient) -> Result<()> {
        self.submit_quiet_hours(client).await.map(|_| ())
    }

    /// Submit the choice made here unless it is settled. One that another device overtook, or
    /// that would loosen what the broker holds and may not, is settled by that answer.
    async fn submit_quiet_hours(&self, client: &BrokerClient) -> Result<Answer> {
        loop {
            let Some(stored) = self
                .run(|ctx| choice(ctx))
                .await?
                .filter(|choice| !choice.settled)
            else {
                return Ok(Answer::Took);
            };
            let mut open = stored;
            if open.misdated {
                let current: QuietHoursCurrent = client.request(&QuietHoursRead {}, WAIT).await?;
                let held = current.choice.map(|choice| choice.at);
                if held != open.seen {
                    // Another device has chosen since, before or after: what it chose stands.
                    open.at = held.unwrap_or(self.now());
                    self.settle_quiet_hours(stored, open).await?;
                    return Ok(Answer::HoldsLater);
                }
                open.at = dated_after(open.seen, self.now());
            }
            let submit = QuietHoursSubmit {
                at: open.at,
                hours: open.hours,
                tighten: open.tighten,
            };
            let answer = match client.request::<_, AuthorityAck>(&submit, WAIT).await {
                Ok(_) => Ok(Answer::Took),
                Err(error) => match error.outcome() {
                    Outcome::PolicyInputStale => Ok(Answer::HoldsLater),
                    Outcome::PolicyDenied => Err(error),
                    // The hours were checked here, so the broker means the date. The clock may
                    // have been put right since that was given.
                    Outcome::Malformed if open.misdated => return Ok(Answer::ClockAhead),
                    Outcome::Malformed => {
                        let misdated = Choice {
                            misdated: true,
                            ..open
                        };
                        self.replace_quiet_hours(stored, misdated).await?;
                        continue;
                    }
                    _ => return Err(error),
                },
            };
            if matches!(answer, Ok(Answer::Took)) {
                self.run_changed(move |ctx| {
                    let update = SharedHours {
                        at: open.at,
                        hours: open.hours,
                    };
                    if shared(ctx)?.is_none_or(|old| old.at < update.at) {
                        ctx.tx.put(kind::SINGLETON, SHARED, &update)?;
                        crate::blocks::tell(ctx, None)?;
                    }
                    if choice(ctx)? == Some(stored) {
                        ctx.tx.put(
                            kind::SINGLETON,
                            KEY,
                            &Choice {
                                settled: true,
                                ..open
                            },
                        )?;
                    }
                    Ok(())
                })
                .await?;
            } else {
                self.settle_quiet_hours(stored, open).await?;
            }
            return answer;
        }
    }

    async fn settle_quiet_hours(&self, stored: Choice, open: Choice) -> Result<()> {
        let settled = Choice {
            settled: true,
            ..open
        };
        self.run_changed(move |ctx| {
            if choice(ctx)? == Some(stored) {
                let mut next = settled;
                if let Some(update) = shared(ctx)?
                    && update.at >= next.at
                {
                    next.at = update.at;
                    next.hours = update.hours;
                }
                ctx.tx.put(kind::SINGLETON, KEY, &next)?;
                crate::availability::refresh(ctx)?;
            }
            Ok(())
        })
        .await
    }

    /// Record what became of the choice `stored`, unless another was made meanwhile: that one
    /// still has to go out.
    async fn replace_quiet_hours(&self, stored: Choice, with: Choice) -> Result<()> {
        self.run(move |ctx| {
            if choice(ctx)? == Some(stored) {
                ctx.tx.put(kind::SINGLETON, KEY, &with)?;
            }
            Ok(())
        })
        .await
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
