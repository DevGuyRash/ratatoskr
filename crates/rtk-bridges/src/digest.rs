//! Durable digest accumulation; the daemon ticks it using its injected clock. A prepared
//! batch stays pending until delivery is acknowledged, so cancellation never skips notices.
use crate::Result;
use crate::error::mapped;
use crate::notice::{Event, LocalAliases, Locator, Notice};
use crate::registration::{DigestChoice, Mode, Registration};
use crate::store::{get, key, put};
use rtk_types::{MessageRef, Outcome, PrincipalId, Timestamp};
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
    items: Vec<Activity>,
}
pub struct Batch {
    pub notice: Notice,
    pub source: MessageRef,
    ids: BTreeSet<MessageRef>,
}
impl Registration {
    pub async fn accumulate(
        &self,
        mut activity: Activity,
        authorization: &rtk_delivery::NotifyAuthorization,
        now: Timestamp,
    ) -> Result<()> {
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
                    return Ok(());
                }
                if p.items.len() >= 1024 {
                    return Err(Outcome::Overloaded.into());
                }
                p.since.get_or_insert(now);
                p.items.push(activity);
                put(tx, &k, &p)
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
        let items: Vec<_> = p.items.iter().collect();
        let Some(last) = items.last() else {
            return Ok(None);
        };
        // View-limited activity can expose only new-message, even inside a summary.
        let event = if items.iter().any(|v| v.per_principal_burn) {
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
