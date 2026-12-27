//! When a device believes that the ticket of a link is gone.
//!
//! The broker answers `not-found` alike, and in the same time, for a ticket that ended and for one
//! it could not look up in time (§13.4), so one such answer decides nothing. Asking again is safe:
//! the same request gets the same answer.
//!
//! - A redemption ends with the third `not-found`, each after the ordinary wait between two tries.
//!   Whoever redeems the link again goes on with the same exchange, because the broker may have
//!   reserved the ticket for it.
//! - The use of a ticket does not end with any number of them. The broker may have taken the first
//!   request, with only its answer lost: then the ticket is used up, and nobody else can finish what
//!   it was used for. It is asked for until the broker says yes, less and less often, while this
//!   device's own records say that the link stands. Only after its end the third `not-found` counts.

use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError};
use rtk_links::wire::ConsumeTicket;
use rtk_types::{DurationMs, HasOutcome, Outcome, RequestId, Timestamp};
use serde::{Deserialize, Serialize};

/// What the broker answered so far to the step a redemption is at, by its exchange. It is stored,
/// so that a restart does not begin anew.
const REFUSED: &str = "link-ticket-refused";
const BELIEVED: u8 = 3;
/// How long the use of a ticket waits after its first `not-found`, and at most.
const FIRST_WAIT: DurationMs = DurationMs::from_secs(2);
const LONGEST_WAIT: DurationMs = DurationMs::from_mins(1);

#[derive(Default, Serialize, Deserialize)]
struct Refused {
    /// The answers that count towards [`BELIEVED`].
    times: u8,
    /// How long the use of the ticket waited last, and until when it does.
    waits: Option<(DurationMs, Timestamp)>,
}

fn refused(ctx: &Ctx<'_>, request: RequestId) -> Result<Refused> {
    let held = ctx.tx.get(REFUSED, request.as_bytes())?;
    Ok(held.unwrap_or_default())
}
/// The exchange `request` ended, whatever the broker said last.
pub(crate) fn forget(ctx: &Ctx<'_>, request: RequestId) -> Result<()> {
    ctx.tx.delete(REFUSED, request.as_bytes())
}
/// The next try may find the ticket: the step waits, as for a server that is away.
fn unsettled() -> SdkError {
    rtk_links::Error::new(Outcome::TargetUnavailable, rtk_links::LINK_MISSING).into()
}

impl Endpoint {
    /// The broker's `answer` to the redemption in the exchange `request`, as far as it is believed.
    pub(crate) async fn believed<T>(&self, request: RequestId, answer: Result<T>) -> Result<T> {
        let gone = match &answer {
            Ok(_) => false,
            Err(error) if error.outcome() == Outcome::NotFound => true,
            // Says nothing about the ticket.
            Err(_) => return answer,
        };
        let waits = self
            .run(move |ctx| {
                let mut held = refused(ctx, request)?;
                held.times = held.times.saturating_add(1);
                if gone && held.times < BELIEVED {
                    ctx.tx.put(REFUSED, request.as_bytes(), &held)?;
                    return Ok(true);
                }
                if ctx.tx.exists(REFUSED, request.as_bytes())? {
                    forget(ctx, request)?;
                }
                Ok(false)
            })
            .await?;
        if waits { Err(unsettled()) } else { answer }
    }

    /// Have the broker use up a ticket as `consume` says, which `ask` requests. `not-found` only
    /// when the ticket cannot count any more.
    pub(crate) async fn use_ticket(
        &self,
        consume: &ConsumeTicket,
        ask: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        let request = consume
            .redemption
            .exchange()
            .map_err(crate::links::mapped)?;
        let (link, expiry) = (consume.redemption.link, consume.expiry);
        let over = move |ctx: &Ctx<'_>| -> Result<bool> {
            Ok(ctx.now >= expiry || crate::links::has_ended(ctx, link)?)
        };
        let due = self
            .run(move |ctx| {
                let waits = refused(ctx, request)?.waits;
                Ok(waits.is_none_or(|(_, until)| ctx.now >= until) || over(ctx)?)
            })
            .await?;
        if !due {
            return Err(unsettled());
        }
        let answer = ask.await;
        if answer.is_ok() {
            rtk_env::failpoint!("link.after_use")?;
        }
        if !matches!(&answer, Err(error) if error.outcome() == Outcome::NotFound) {
            return self.believed(request, answer).await;
        }
        let waits = self
            .run(move |ctx| {
                if over(ctx)? {
                    return Ok(false);
                }
                let mut held = refused(ctx, request)?;
                let wait = held.waits.map_or(FIRST_WAIT, |(last, _)| {
                    DurationMs::from_millis(last.as_millis().saturating_mul(2)).min(LONGEST_WAIT)
                });
                held.waits = Some((wait, ctx.now.saturating_add(wait)));
                ctx.tx.put(REFUSED, request.as_bytes(), &held)?;
                Ok(true)
            })
            .await?;
        if waits {
            return Err(unsettled());
        }
        self.believed(request, answer).await
    }
}
