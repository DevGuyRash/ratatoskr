//! When a request's closure burns what is tied to it (PRD §6.5, §8.4, §8.6).
//!
//! The sequencer reads signed headers and no bodies, so it derives the closure from the state
//! changes they claim. A member derives it from the same headers to check a tombstone, and from
//! the request's own lifecycle to decide what it still shows.
use rtk_proto::{BurnAuthorization, StateChange};
use rtk_types::{BurnTrigger, HeaderDigest, RequestId, Timestamp, defaults};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::integrity::RequestClosure;
use crate::policy::dispute_window_end;

type Transition = (HeaderDigest, Timestamp);

/// The sequenced state changes of one request that bear on its closure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTimeline {
    operational: Option<Transition>,
    accepted: Option<Transition>,
    disputed: Option<Transition>,
    resolved: Option<Transition>,
}

impl RequestTimeline {
    /// Add the change `header` claims, sequenced at `at`. A dead-lettered request can be redriven
    /// and close again: its acceptance and dispute then run from the latest close.
    pub fn record(&mut self, change: StateChange, header: HeaderDigest, at: Timestamp) {
        let transition = Some((header, at));
        match change {
            StateChange::Complete | StateChange::Cancel | StateChange::DeadLetter => {
                *self = Self {
                    operational: transition,
                    ..Self::default()
                };
            }
            StateChange::Accept if self.disputed.is_none() => self.accepted = transition,
            StateChange::Dispute => {
                self.disputed = transition;
                self.resolved = None;
            }
            StateChange::ResolveDispute if self.disputed.is_some() => self.resolved = transition,
            _ => {}
        }
    }

    /// When the request closes for `trigger` at the latest, as far as its changes tell. None while
    /// it is open or disputed.
    pub fn closes_at(&self, trigger: BurnTrigger) -> Result<Option<Timestamp>, Error> {
        let Some((_, closed_at)) = self.operational else {
            return Ok(None);
        };
        match (trigger, self.disputed, self.resolved) {
            (BurnTrigger::OnOperationalClose, ..) => Ok(Some(closed_at)),
            (BurnTrigger::OnDisputeClose, _, Some((_, resolved_at))) => Ok(Some(resolved_at)),
            (BurnTrigger::OnDisputeClose, None, None) => dispute_window_end(
                closed_at,
                self.accepted.map(|(_, at)| at),
                defaults::ACCEPTANCE_DEADLINE,
                defaults::DISPUTE_WINDOW,
            )
            .map(Some),
            _ => Ok(None),
        }
    }

    /// The closure that fires `trigger`, once `now` has reached it. A lapse has no statement of
    /// its own: it follows from the operational close and the time that passed.
    pub fn closure(
        &self,
        request: RequestId,
        trigger: BurnTrigger,
        now: Timestamp,
    ) -> Result<Option<RequestClosure>, Error> {
        let (Some(end), Some((operational, operational_closed_at))) =
            (self.closes_at(trigger)?, self.operational)
        else {
            return Ok(None);
        };
        if end > now {
            return Ok(None);
        }
        let dispute = trigger == BurnTrigger::OnDisputeClose;
        let later = [self.accepted, self.disputed, self.resolved];
        Ok(Some(RequestClosure {
            request,
            transitions: std::iter::once(operational)
                .chain(
                    later
                        .into_iter()
                        .flatten()
                        .filter(|_| dispute)
                        .map(|(digest, _)| digest),
                )
                .collect(),
            acceptance_or_lapse: dispute
                .then(|| self.accepted.map_or(operational, |(digest, _)| digest)),
            window_end: dispute.then_some(end),
            operational_closed_at,
            dispute_closed_at: dispute.then_some(end),
        }))
    }
}

impl RequestClosure {
    /// What a tombstone carries for this closure (§8.6).
    pub fn authorization(&self) -> BurnAuthorization {
        BurnAuthorization::RequestClose {
            transitions: self.transitions.clone(),
            acceptance_or_lapse: self.acceptance_or_lapse,
            window_end: self.window_end,
        }
    }
}
