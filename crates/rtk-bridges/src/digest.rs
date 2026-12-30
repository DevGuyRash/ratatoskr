//! Durable digest accumulation; the daemon ticks it using its injected clock. A prepared
//! batch stays pending until delivery is acknowledged, so cancellation never skips notices.
use crate::Result;
use crate::error::mapped;
use crate::notice::{Event, LocalAliases, Locator, Notice};
use crate::registration::{DigestChoice, Mode, Registration};
use crate::store::{get, key, put};
use rtk_types::{MessageRef, Outcome, PrincipalId, RequestId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Serialize, Deserialize)]
pub struct Activity {
    pub message: MessageRef,
    pub event: Event,
    pub locator: Locator,
    pub sender: Option<PrincipalId>,
    pub per_principal_burn: bool,
}
#[derive(Default, Serialize, Deserialize)]
struct Pending {
    since: Option<Timestamp>,
    requests_since: Option<Timestamp>,
    items: Vec<Activity>,
}
pub struct Batch {
    pub notice: Notice,
    pub source: MessageRef,
    pub(crate) ids: BTreeSet<MessageRef>,
    pub(crate) open_requests: bool,
}
impl Batch {
    /// The activity this notice reports, for the durable in-flight record.
    pub fn ids(&self) -> &BTreeSet<MessageRef> {
        &self.ids
    }
}
/// The one notice whose delivery is in progress. It is written before the request is
/// submitted. Only a proven unsent, unusable plan may be replaced after a crash.
/// The pending activity is released only when delivery is acknowledged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flight {
    pub request: RequestId,
    pub source: MessageRef,
    ids: BTreeSet<MessageRef>,
    pub(crate) open_requests: bool,
    pub started: Timestamp,
}
impl Flight {
    pub fn ids(&self) -> &BTreeSet<MessageRef> {
        &self.ids
    }
}
/// Backoff after a definite refusal. The pending activity is kept; the next notice is built
/// from whatever is pending when the delay ends.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retry {
    pub failures: u32,
    pub until: Timestamp,
    pub last: Option<rtk_types::Outcome>,
}
pub(crate) enum Accumulation {
    Added,
    Unchanged,
    Full,
}

impl Registration {
    pub async fn accumulate(
        &self,
        activity: Activity,
        authorization: &rtk_delivery::NotifyAuthorization,
        now: Timestamp,
    ) -> Result<()> {
        match self.try_accumulate(activity, authorization, now).await? {
            Accumulation::Full => Err(Outcome::Overloaded.into()),
            _ => Ok(()),
        }
    }

    // Only capacity ends a scan. A store or compute pool overload is still a fault.
    pub(crate) async fn try_accumulate(
        &self,
        mut activity: Activity,
        authorization: &rtk_delivery::NotifyAuthorization,
        now: Timestamp,
    ) -> Result<Accumulation> {
        let _admit = self.admit(now).await?;
        let Mode::Notify {
            opt_ins, choice, ..
        } = self.config.mode
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        if activity.message.space != self.config.space {
            return Err(Outcome::TargetMismatch.into());
        }
        rtk_delivery::authorize_notify(authorization).map_err(mapped)?;
        if activity.per_principal_burn {
            activity.event = Event::NewMessage;
            activity.sender = None;
        }
        if !opt_ins.allows(activity.event)
            || (choice == DigestChoice::MentionsAndReplies
                && !matches!(activity.event, Event::Mention | Event::Reply))
        {
            return Err(Outcome::DeclinedByRecipientPolicy.into());
        }
        let k = key("digest", &self.config.id)?;
        self.store
            .transaction(move |tx| {
                let mut p: Pending = get(tx, &k)?.unwrap_or_default();
                if p.items.iter().any(|v| v.message == activity.message) {
                    return Ok(Accumulation::Unchanged);
                }
                if p.items.len() >= 1024 {
                    return Ok(Accumulation::Full);
                }
                p.since.get_or_insert(now);
                p.items.push(activity);
                put(tx, &k, &p)?;
                Ok(Accumulation::Added)
            })
            .await
    }
    /// `eligible` comes from the current burn feed and policy projection at authorization
    /// time. No opaque callback may inject additional content into the closed notice.
    pub async fn digest(
        &self,
        aliases: &LocalAliases,
        eligible: &BTreeSet<MessageRef>,
        now: Timestamp,
    ) -> Result<Option<Batch>> {
        let _admit = self.admit(now).await?;
        let Mode::Notify {
            cadence, opt_ins, ..
        } = self.config.mode
        else {
            return Err(Outcome::PolicyDenied.into());
        };
        let k = key("digest", &self.config.id)?;
        let eligible = eligible.clone();
        let p: Pending = self
            .store
            .transaction(move |tx| {
                let mut pending: Pending = get(tx, &k)?.unwrap_or_default();
                pending
                    .items
                    .retain(|item| eligible.contains(&item.message));
                if pending.items.is_empty() {
                    pending.since = None;
                }
                put(tx, &k, &pending)?;
                Ok(pending)
            })
            .await?;
        let Some(since) = p.since else {
            return Ok(None);
        };
        if now
            .checked_since(since)
            .is_none_or(|age| age < cadence.interval())
        {
            return Ok(None);
        }
        // Separate membership changes from message counts in a periodic summary.
        let split = self.config.mode.summary_interval().is_some();
        let members = split && p.items.iter().any(|item| item.event == Event::NewMember);
        let items: Vec<_> = p
            .items
            .iter()
            .filter(|item| !split || (item.event == Event::NewMember) == members)
            .collect();
        let Some(last) = items.last() else {
            return Ok(None);
        };
        // View-limited activity can expose only new-message, even inside a summary.
        let event = if members {
            Event::NewMember
        } else if items.iter().any(|v| v.per_principal_burn) {
            Event::NewMessage
        } else if items.len() == 1 && cadence == crate::registration::Cadence::Immediate {
            last.event
        } else {
            Event::Digest
        };
        let notice = Notice::build(
            aliases,
            self.config.space,
            event,
            items.len() as u64,
            last.locator.clone(),
            if items.len() == 1 && cadence == crate::registration::Cadence::Immediate {
                last.sender
            } else {
                None
            },
            opt_ins,
        )
        .map_err(crate::error::mapped)?;
        Ok(Some(Batch {
            notice,
            source: last.message,
            open_requests: false,
            ids: items.into_iter().map(|a| a.message).collect(),
        }))
    }
    pub async fn acknowledge_digest(&self, batch: Batch, now: Timestamp) -> Result<()> {
        let k = key("digest", &self.config.id)?;
        self.store
            .transaction(move |tx| {
                let mut p: Pending = get(tx, &k)?.unwrap_or_default();
                p.items.retain(|a| !batch.ids.contains(&a.message));
                p.since = (!p.items.is_empty()).then_some(now);
                put(tx, &k, &p)
            })
            .await
    }
}

impl Registration {
    /// Requests are a snapshot at each interval, independent of message arrivals.
    /// A nonempty interval advances atomically with the acknowledgement of its flight.
    pub(crate) async fn requests_due(&self, now: Timestamp) -> Result<bool> {
        let Some(interval) = self.config.mode.summary_interval() else {
            return Ok(false);
        };
        let k = key("digest", &self.config.id)?;
        self.store
            .transaction(move |tx| {
                let mut pending: Pending = get(tx, &k)?.unwrap_or_default();
                if let Some(since) = pending.requests_since {
                    return Ok(now >= since.saturating_add(interval));
                }
                pending.requests_since = Some(now);
                put(tx, &k, &pending)?;
                Ok(false)
            })
            .await
    }

    pub(crate) async fn no_open_requests(&self, now: Timestamp) -> Result<()> {
        let k = key("digest", &self.config.id)?;
        self.store
            .transaction(move |tx| {
                let mut pending: Pending = get(tx, &k)?.unwrap_or_default();
                pending.requests_since = Some(now);
                put(tx, &k, &pending)
            })
            .await
    }

    /// Activity not yet reported, oldest first.
    pub async fn pending(&self) -> Result<Vec<MessageRef>> {
        let k = key("digest", &self.config.id)?;
        let p: Pending = self.store.get(k).await?.unwrap_or_default();
        Ok(p.items.iter().map(|a| a.message).collect())
    }
    pub async fn flight(&self) -> Result<Option<Flight>> {
        Ok(self
            .store
            .get::<Option<Flight>>(key("notify-flight", &self.config.id)?)
            .await?
            .flatten())
    }
    /// Record the notice about to be submitted. Refuses a second concurrent flight.
    pub async fn begin_flight(
        &self,
        batch: &Batch,
        request: RequestId,
        now: Timestamp,
    ) -> Result<()> {
        let k = key("notify-flight", &self.config.id)?;
        let flight = Flight {
            request,
            source: batch.source,
            ids: batch.ids.clone(),
            open_requests: batch.open_requests,
            started: now,
        };
        self.store
            .transaction(move |tx| {
                if get::<Option<Flight>>(tx, &k)?.flatten().is_some() {
                    return Err(Outcome::CasConflict.into());
                }
                put(tx, &k, &Some(flight))
            })
            .await
    }
    /// End the in-flight notice. `delivered` releases exactly the activity it reported;
    /// otherwise everything stays pending.
    pub async fn finish_flight(&self, delivered: bool, now: Timestamp) -> Result<()> {
        let flight_key = key("notify-flight", &self.config.id)?;
        let digest_key = key("digest", &self.config.id)?;
        let history_key = key("notify-delivered", &self.config.id)?;
        self.store
            .transaction(move |tx| {
                let Some(flight) = get::<Option<Flight>>(tx, &flight_key)?.flatten() else {
                    return Ok(());
                };
                if delivered {
                    let mut history: Vec<Timestamp> = get(tx, &history_key)?.unwrap_or_default();
                    history.push(now);
                    history.drain(..history.len().saturating_sub(128));
                    put(tx, &history_key, &history)?;
                    let mut p: Pending = get(tx, &digest_key)?.unwrap_or_default();
                    if flight.open_requests {
                        p.requests_since = Some(now);
                    } else {
                        p.items.retain(|a| !flight.ids.contains(&a.message));
                        if p.items.is_empty() {
                            p.since = None;
                        }
                    }
                    put(tx, &digest_key, &p)?;
                }
                put(tx, &flight_key, &None::<Flight>)
            })
            .await
    }
    /// The most recent acknowledged notices, recorded with release of the batch (§21.1).
    pub async fn delivered_notices(&self) -> Result<Vec<Timestamp>> {
        Ok(self
            .store
            .get(key("notify-delivered", &self.config.id)?)
            .await?
            .unwrap_or_default())
    }

    pub async fn retry(&self) -> Result<Retry> {
        Ok(self
            .store
            .get(key("notify-retry", &self.config.id)?)
            .await?
            .unwrap_or_default())
    }
    pub async fn set_retry(&self, retry: Retry) -> Result<()> {
        self.store
            .put(key("notify-retry", &self.config.id)?, retry)
            .await
    }
    /// The highest message sequence already considered for this registration.
    pub async fn cursor(&self) -> Result<rtk_types::Seq> {
        Ok(self
            .store
            .get(key("notify-cursor", &self.config.id)?)
            .await?
            .unwrap_or(rtk_types::Seq(0)))
    }
    pub async fn set_cursor(&self, seq: rtk_types::Seq) -> Result<()> {
        self.store
            .put(key("notify-cursor", &self.config.id)?, seq)
            .await
    }
    /// Principals last seen in the space; growth is a `new-member` event.
    pub async fn roster(&self) -> Result<Option<BTreeSet<PrincipalId>>> {
        self.store.get(key("notify-roster", &self.config.id)?).await
    }
    pub async fn set_roster(&self, members: BTreeSet<PrincipalId>) -> Result<()> {
        self.store
            .put(key("notify-roster", &self.config.id)?, members)
            .await
    }
}
