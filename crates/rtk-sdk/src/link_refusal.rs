//! How a device goes on asking about the ticket of a link that the broker does not find.
//!
//! The broker answers `not-found` alike, and in the same time, for a ticket that ended and for one
//! the asker may not see now (§13.4), and `target-unavailable` when it could not look the ticket up
//! in time. It may also have taken the very first request, with only its answer lost. So no number
//! of such answers decides anything. Asking again is safe: the same request gets the same answer. So
//! it is asked again, less and less often, also after a restart.
//!
//! - A redemption goes on until its exchange is over. With the third such answer the person reads
//!   that the link may be gone, and can cancel ([`Endpoint::cancel_redemption`]).
//! - The use of a ticket goes on until the broker says yes, or `not-admitted`, which only the
//!   ticket's creator hears: the use was not taken and cannot be any more. An enrollment asks after
//!   the link's end too, without an end of its own. A join is over with its exchange.
//! - The creator's word that a reservation is let go is said until the broker took it or the link
//!   ended. Until then the broker would still let that device in.

use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError};
use rtk_types::{DurationMs, HasOutcome, Outcome, RequestId, Timestamp};
use serde::{Deserialize, Serialize};

/// The answers without the ticket to the step an exchange of a link is at.
const MISSED: &str = "link-ticket-missed";
/// After so many the person is told that the link may be gone.
const TOLD: u8 = 3;
/// How long the device waits after the first one, and at most.
const FIRST_WAIT: DurationMs = DurationMs::from_secs(2);
const LONGEST_WAIT: DurationMs = DurationMs::from_mins(1);

#[derive(Serialize, Deserialize)]
struct Missed {
    times: u8,
    /// How long the device waits since the last one, and until when.
    wait: DurationMs,
    until: Timestamp,
}

fn missed(ctx: &Ctx<'_>, request: RequestId) -> Result<Option<Missed>> {
    ctx.tx.get(MISSED, request.as_bytes())
}
/// The step was answered, the exchange `request` ended, or its person wants the next try now.
pub(crate) fn forget(ctx: &Ctx<'_>, request: RequestId) -> Result<()> {
    ctx.tx.delete(MISSED, request.as_bytes())
}
/// Whether the ticket was missed so often that its link may well be gone.
pub(crate) fn often(ctx: &Ctx<'_>, request: RequestId) -> Result<bool> {
    Ok(missed(ctx, request)?.is_some_and(|held| held.times >= TOLD))
}
/// The next try may find the ticket: the step waits, as for a server that is away.
pub(crate) fn unsettled() -> SdkError {
    rtk_links::Error::new(Outcome::TargetUnavailable, rtk_links::LINK_MISSING).into()
}

impl Endpoint {
    /// Take the step of the exchange `request` that `ask` asks the broker for, if it is due.
    /// `not-found` stands only after `end`, and never without one. A look-up that took too long never
    /// does.
    pub(crate) async fn ask_ticket<T>(
        &self,
        request: RequestId,
        end: Option<Timestamp>,
        ask: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let due = self
            .run(move |ctx| Ok(missed(ctx, request)?.is_none_or(|held| held.until <= ctx.now)))
            .await?;
        if !due {
            return Err(unsettled());
        }
        let answer = ask.await;
        let stands_from = match &answer {
            Ok(_) => Some(Timestamp::UNIX_EPOCH),
            Err(error) => match error.outcome() {
                Outcome::NotAdmitted => Some(Timestamp::UNIX_EPOCH),
                Outcome::NotFound => end,
                Outcome::TargetUnavailable => None,
                // No word about the ticket.
                _ => return answer,
            },
        };
        let waits = self
            .run(move |ctx| {
                let held = missed(ctx, request)?;
                if stands_from.is_some_and(|from| from <= ctx.now) {
                    if held.is_some() {
                        forget(ctx, request)?;
                    }
                    return Ok(false);
                }
                let (times, wait) = held.map_or((0, FIRST_WAIT), |held| {
                    let wait = held.wait.saturating_add(held.wait);
                    (held.times, wait.min(LONGEST_WAIT))
                });
                let held = Missed {
                    times: times.saturating_add(1),
                    wait,
                    until: ctx.now.saturating_add(wait),
                };
                ctx.tx.put(MISSED, request.as_bytes(), &held)?;
                Ok(true)
            })
            .await?;
        if waits { Err(unsettled()) } else { answer }
    }
}
