//! When a request's closure burns what is tied to it (PRD §6.5, §8.4, §8.6).
//!
//! The sequencer reads signed headers and no bodies, so it derives the closure from the state
//! changes they claim. A member derives it from the same headers to check a tombstone, and from
//! the request's own lifecycle to decide what it still shows.
use rtk_proto::{BurnAuthorization, StateChange};
use rtk_types::{
    BurnTrigger, ClosingWindows, DeviceId, Generation, HeaderDigest, PrincipalId, RequestId,
    Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::integrity::RequestClosure;
use crate::policy::dispute_window_end;

type Transition = (HeaderDigest, Timestamp);

/// Who a sequenced state change comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Author {
    pub device: DeviceId,
    pub principal: PrincipalId,
    /// Whether it held the right to claim requests then.
    pub may_claim: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Claim {
    device: DeviceId,
    until: Timestamp,
}

/// A generation-zero cancellation describes the requester's view when it
/// queued the control. Only the sequenced lease determines whether work
/// has stopped (§6.5, §14.4). A holder can also stop by declining.
pub fn at_fence(
    change: StateChange,
    generation: Generation,
    running: bool,
    stopping: bool,
) -> StateChange {
    match change {
        StateChange::Cancel | StateChange::CancelDescendants if generation == Generation(0) => {
            if running {
                StateChange::CancelDescendants
            } else {
                StateChange::Cancel
            }
        }
        StateChange::Decline if stopping => StateChange::Cancel,
        _ => change,
    }
}

/// Who may change one request's state, as the signed headers alone tell it (§6.5, §8.6). The
/// sequencer enforces the same when it takes a statement. A member checks it again, because a
/// statement of anybody else would delete evidence at everyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestParties {
    requester: (DeviceId, PrincipalId),
    claim: Option<Claim>,
    /// The latest claim generation.
    generation: Generation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    appointment: Option<[u8; 32]>,
    closed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    stopping: bool,
}

impl RequestParties {
    /// The request is `author`'s.
    pub fn new(author: Author) -> Self {
        Self {
            requester: (author.device, author.principal),
            claim: None,
            generation: Generation(0),
            appointment: None,
            closed: false,
            stopping: false,
        }
    }

    /// Interpret a transition at this position, before applying it. A
    /// repeated requester cancellation must not restart a dispute window.
    pub fn transition(
        &self,
        change: StateChange,
        generation: Generation,
        at: Timestamp,
    ) -> StateChange {
        at_fence(
            change,
            generation,
            self.closed || self.claim.is_some_and(|claim| at < claim.until),
            self.stopping,
        )
    }

    /// Apply an authorized cancellation of this request or a shared
    /// ancestor. Return whether this is a new operational close.
    pub fn cancel(&mut self, at: Timestamp) -> bool {
        if self.closed {
            return false;
        }
        self.stopping = self.transition(StateChange::Cancel, Generation(0), at)
            == StateChange::CancelDescendants;
        self.closed = !self.stopping;
        self.closed
    }

    /// Replay a sequenced transition, resolving appointments against the exact signer.
    /// The sequencer fences concurrent claims. A higher generation in its log
    /// supersedes the old lease even before news of a revocation arrives.
    pub fn take_in(
        &mut self,
        target: (rtk_types::SpaceId, RequestId),
        change: StateChange,
        author: Author,
        generation: Generation,
        at: Timestamp,
    ) -> Result<bool, Error> {
        let valid = resolve(
            &mut self.appointment,
            target.0,
            target.1,
            change,
            author.principal,
            self.requester.1 == author.principal,
        )?;
        Ok(match valid {
            Some(StateChange::AppointedAccept(_) | StateChange::AppointedResolve(_)) => true,
            Some(other) => {
                let mut next = *self;
                if other.is_claim() && generation > self.generation {
                    next.release();
                }
                let accepted = next.take(other, author, generation, at);
                if accepted {
                    *self = next;
                }
                accepted
            }
            None => false,
        })
    }

    pub fn requester(&self) -> PrincipalId {
        self.requester.1
    }

    /// The device that holds the claim, whether or not its lease still runs.
    pub fn holder(&self) -> Option<DeviceId> {
        self.claim.map(|claim| claim.device)
    }

    /// The holder's device left the space or was revoked: anybody may claim next (§4.7).
    pub fn release(&mut self) {
        self.claim = None;
    }

    /// Take `change`, which `author` stated at claim generation `generation`, sequenced at `at`.
    /// Whether it counts.
    ///
    /// - A claim counts from a member that may claim, while no other claim runs.
    /// - Renewing, declining, completing and dead-lettering are the holder's, at its generation
    ///   and within its lease.
    /// - Cancelling is the holder's or the requester's.
    /// - Accepting and resolving a dispute are the requester's.
    /// - A dispute counts from anybody. It only keeps evidence longer, and an acceptance
    ///   authority that the sealed request names may raise one, whom no header shows.
    pub fn take(
        &mut self,
        change: StateChange,
        author: Author,
        generation: Generation,
        at: Timestamp,
    ) -> bool {
        if (self.closed && change.lease().is_some()) || (self.stopping && change.is_claim()) {
            return false;
        }
        let running = self.claim.filter(|claim| at < claim.until);
        let holds = running.is_some_and(|claim| claim.device == author.device)
            && generation == self.generation;
        match change {
            // The same statement again.
            StateChange::Claim | StateChange::ClaimFor(_) if holds => true,
            StateChange::Claim | StateChange::ClaimFor(_) => {
                let until = change.lease().map(|lease| at.saturating_add(lease));
                let (Some(until), false) = (until, self.closed) else {
                    return false;
                };
                if running.is_some() || !author.may_claim || generation <= self.generation {
                    return false;
                }
                self.generation = generation;
                self.claim = Some(Claim {
                    device: author.device,
                    until,
                });
                true
            }
            StateChange::Renew | StateChange::RenewFor(_) => {
                if let (true, Some(claim), Some(lease)) =
                    (holds, self.claim.as_mut(), change.lease())
                {
                    claim.until = claim.until.max(at.saturating_add(lease));
                }
                holds
            }
            StateChange::Decline => {
                if holds {
                    self.claim = None;
                    if self.stopping {
                        self.closed = true;
                        self.stopping = false;
                    }
                }
                holds
            }
            StateChange::Cancel | StateChange::CancelDescendants if generation == Generation(0) => {
                if self.requester.1 != author.principal {
                    return false;
                }
                self.cancel(at);
                true
            }
            StateChange::Complete | StateChange::Cancel => {
                if holds {
                    self.closed = true;
                    self.stopping = false;
                }
                holds
            }
            StateChange::CancelDescendants => false,
            StateChange::DeadLetter => holds,
            StateChange::Accept | StateChange::ResolveDispute => {
                self.requester.1 == author.principal
            }
            StateChange::Dispute => true,
            StateChange::AppointedAccept(_) | StateChange::AppointedResolve(_) => false,
            StateChange::FollowBurn { .. }
            | StateChange::Appoint(_)
            | StateChange::RoleChange
            | StateChange::Submit(_)
            | StateChange::Subscription(_)
            | StateChange::RevokeApproval
            | StateChange::CloseSpace
            | StateChange::AuthorityChange
            | StateChange::RaiseRetentionFloor(_) => false,
        }
    }
}

/// Bind a fresh opening to one principal and one request, without listing that
/// principal in a public header before they exercise the appointment.
pub fn appointment(
    space: rtk_types::SpaceId,
    request: RequestId,
    principal: PrincipalId,
    opening: [u8; 16],
) -> Result<[u8; 32], Error> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.request.appointment",
        &(space, request, principal, opening),
    )?)
}

/// Inspect only authenticated changes. A later requester appointment supersedes the former one.
pub fn resolve(
    current: &mut Option<[u8; 32]>,
    space: rtk_types::SpaceId,
    request: RequestId,
    change: StateChange,
    signer: PrincipalId,
    requester: bool,
) -> Result<Option<StateChange>, Error> {
    match change {
        StateChange::Appoint(commitment) => {
            if requester {
                *current = Some(commitment);
            }
            Ok(None)
        }
        StateChange::AppointedAccept(opening) | StateChange::AppointedResolve(opening) => {
            Ok((*current == Some(appointment(space, request, signer, opening)?)).then_some(change))
        }
        _ => Ok(Some(change)),
    }
}

/// The sequenced state changes of one request that bear on its closure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTimeline {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_close: Option<HeaderDigest>,
    operational: Option<Transition>,
    accepted: Option<Transition>,
    disputed: Option<Transition>,
    resolved: Option<Transition>,
    /// Kept only where the request states windows of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    windows: Option<ClosingWindows>,
}

impl RequestTimeline {
    /// The timeline of a request that was just sequenced, if its header states anything about its
    /// closure (§6.5).
    pub fn submitted(change: Option<StateChange>) -> Option<Self> {
        match change {
            Some(StateChange::Submit(windows)) => Some(Self {
                windows: Some(windows),
                ..Self::default()
            }),
            _ => None,
        }
    }

    /// A checked ancestor cancellation or force notice. Never restart a running dispute window.
    pub fn linked(&mut self, notice: HeaderDigest, at: Timestamp) {
        if self.operational.is_none() {
            self.record(StateChange::Cancel, notice, at);
            self.linked_close = Some(notice);
        }
    }

    /// Only after the driver has verified every eligible claimant declined (§6.6).
    /// The final signed decline is the operational close, without a result.
    pub fn exhausted(&mut self, decline: HeaderDigest, at: Timestamp) {
        self.record(StateChange::Cancel, decline, at);
    }

    /// A signed objection holds evidence until an authorized resolution (§8.4).
    pub fn open_dispute(&self) -> bool {
        self.disputed.is_some() && self.resolved.is_none()
    }

    /// Add the change `header` claims, sequenced at `at`. A dead-lettered request can be redriven
    /// and close again: its acceptance and dispute then run from the latest close.
    pub fn record(&mut self, change: StateChange, header: HeaderDigest, at: Timestamp) {
        let transition = Some((header, at));
        match change {
            StateChange::Complete | StateChange::Cancel | StateChange::DeadLetter
                if self.open_dispute() =>
            {
                // A later report cannot settle a dispute, even after a forced close.
                self.operational.get_or_insert((header, at));
            }
            StateChange::Complete | StateChange::Cancel | StateChange::DeadLetter => {
                *self = Self {
                    operational: transition,
                    windows: self.windows,
                    ..Self::default()
                };
            }
            StateChange::Accept | StateChange::AppointedAccept(_) if self.disputed.is_none() => {
                self.accepted = transition
            }
            StateChange::Dispute => {
                self.disputed = transition;
                self.resolved = None;
            }
            StateChange::ResolveDispute | StateChange::AppointedResolve(_)
                if self.disputed.is_some() =>
            {
                self.resolved = transition
            }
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
            (BurnTrigger::OnDisputeClose, None, None) => {
                let windows = self.windows.unwrap_or_default();
                dispute_window_end(
                    closed_at,
                    self.accepted.map(|(_, at)| at),
                    windows.acceptance,
                    windows.dispute,
                )
                .map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Lookup in a timeline received through a confirmed epoch handoff.
    pub fn transition_at(&self, digest: HeaderDigest) -> Option<Timestamp> {
        [
            self.operational,
            self.accepted,
            self.disputed,
            self.resolved,
        ]
        .into_iter()
        .flatten()
        .find_map(|(header, at)| (header == digest).then_some(at))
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
            authenticated: self
                .linked_close
                .map(|digest| (digest, operational_closed_at))
                .into_iter()
                .collect(),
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
