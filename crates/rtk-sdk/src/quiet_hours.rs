//! This principal's quiet hours (PRD §11.2). The home broker computes wake grants from them, so
//! they are disclosed to it; this endpoint applies them too, whatever the broker granted.
use std::time::Duration;

use rtk_types::{Outcome, QuietHours, Timestamp, WakeLevel};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result};

const KEY: &[u8] = b"quiet-hours";

/// The choice made at this endpoint and whether the broker has taken it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Choice {
    at: Timestamp,
    hours: Option<QuietHours>,
    published: bool,
}

/// The quiet hours in force at this endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietHoursView {
    /// The hours, or none.
    pub hours: Option<QuietHours>,
    /// Whether the broker applies them as well.
    pub at_broker: bool,
}

/// The highest wake this endpoint's own quiet hours let through now.
pub(crate) fn ceiling(ctx: &Ctx<'_>) -> Result<WakeLevel> {
    Ok(rtk_wake::quiet_hours_ceiling(hours(ctx)?.as_ref(), ctx.now))
}
/// The quiet hours in force here.
pub(crate) fn hours(ctx: &Ctx<'_>) -> Result<Option<QuietHours>> {
    let choice: Option<Choice> = ctx.tx.get(kind::SINGLETON, KEY)?;
    Ok(choice.and_then(|choice| choice.hours))
}

impl Endpoint {
    /// Choose this principal's quiet hours, or none. They hold here at once; the broker takes
    /// them with [`publish_quiet_hours`](Self::publish_quiet_hours).
    pub async fn set_quiet_hours(&self, hours: Option<QuietHours>) -> Result<()> {
        if hours.is_some_and(|hours| !hours.is_valid()) {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let previous: Option<Choice> = ctx.tx.get(kind::SINGLETON, KEY)?;
            if previous.is_some_and(|choice| choice.hours == hours) {
                return Ok(());
            }
            // The latest choice stands at the broker, so a later one is never dated earlier.
            let at = match previous {
                Some(choice) => ctx.now.max(
                    choice
                        .at
                        .saturating_add(rtk_types::DurationMs::from_millis(1)),
                ),
                None => ctx.now,
            };
            ctx.tx.put(
                kind::SINGLETON,
                KEY,
                &Choice {
                    at,
                    hours,
                    published: false,
                },
            )?;
            // Members who were shown the old ones see these.
            crate::availability::refresh(ctx)
        })
        .await
    }

    /// Give the broker the latest choice, if it does not have it yet.
    pub async fn publish_quiet_hours(&self, client: &BrokerClient) -> Result<()> {
        let choice = self
            .run(|ctx| ctx.tx.get::<Choice>(kind::SINGLETON, KEY))
            .await?;
        let Some(choice) = choice.filter(|choice| !choice.published) else {
            return Ok(());
        };
        let submit = rtk_broker::wire::QuietHoursSubmit {
            at: choice.at,
            hours: choice.hours,
        };
        let _: rtk_broker::wire::AuthorityAck =
            client.request(&submit, Duration::from_secs(30)).await?;
        self.run(move |ctx| {
            // A choice made meanwhile still has to go out.
            if ctx.tx.get::<Choice>(kind::SINGLETON, KEY)? == Some(choice) {
                ctx.tx.put(
                    kind::SINGLETON,
                    KEY,
                    &Choice {
                        published: true,
                        ..choice
                    },
                )?;
            }
            Ok(())
        })
        .await
    }

    /// The quiet hours in force here.
    pub async fn quiet_hours(&self) -> Result<QuietHoursView> {
        self.run(|ctx| {
            let choice: Option<Choice> = ctx.tx.get(kind::SINGLETON, KEY)?;
            Ok(QuietHoursView {
                hours: choice.and_then(|choice| choice.hours),
                at_broker: choice.is_some_and(|choice| choice.published),
            })
        })
        .await
    }
}
