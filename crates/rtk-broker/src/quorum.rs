//! Quorum wakes (PRD §6.6): k of n members acknowledge a message or claim a request before a
//! deadline. Both are visible to the sequencer, so it evaluates the condition under the space's
//! fence. It wakes nobody by itself: the member that set the condition reads the decision and
//! sends the message that wakes (§11.4).
use std::collections::{BTreeMap, BTreeSet};

use rtk_types::{DurationMs, MessageRef, PrincipalId, RequestId, Seq, SpaceId, Timestamp};
pub use rtk_wake::QuorumDecision;
use rtk_wake::QuorumWake;
use serde::{Deserialize, Serialize};

/// The most conditions on one message or request, of all members and of one.
const MAX_WATCHES: usize = 256;
const MAX_WATCHES_OF_ONE: usize = 8;
/// How long after its deadline a decided condition occupies a watch slot.
const KEPT: DurationMs = DurationMs::from_days(1);
/// The most members one condition names.
pub(crate) const MAX_PARTICIPANTS: usize = 1024;

/// What members do for a condition to be met.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumTarget {
    /// They acknowledge this message, or say they acted on it. Only its sender sees who did
    /// (§9.2), so only its sender watches it.
    Message(MessageRef),
    /// They claim this request.
    Request(RequestId),
    /// Claim a direct child of this request in the same space.
    Children(RequestId),
}

/// Set a condition, or read how it stands: the same frame does both.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumWatch {
    /// The space.
    pub space: SpaceId,
    /// The condition's own ID, chosen by the member that sets it.
    pub id: RequestId,
    /// What is watched.
    pub target: QuorumTarget,
    /// How many of `participants` it takes.
    pub required: u32,
    /// The members that count.
    pub participants: BTreeSet<PrincipalId>,
    /// When it lapses.
    pub deadline: Timestamp,
}

/// How a condition stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumState {
    /// The space.
    pub space: SpaceId,
    /// The condition.
    pub id: RequestId,
    /// The decision. A final one never changes.
    pub decision: QuorumDecision,
    /// The participants counted so far.
    pub arrived: BTreeSet<PrincipalId>,
}

impl rtk_proto::FrameBody for QuorumWatch {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "quorum.watch";
}
impl rtk_proto::FrameBody for QuorumState {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "quorum.state";
}

/// Where the presence at a target is kept. A message is named by its position alone, so what a
/// member's receipt says about its header makes no second row.
pub(crate) fn key(target: &QuorumTarget) -> rtk_proto::DedupKey {
    match target {
        QuorumTarget::Message(message) => message_key(message.seq),
        QuorumTarget::Children(request) => {
            crate::wire::state_key("quorum-children", request.as_bytes())
        }
        QuorumTarget::Request(request) => {
            crate::wire::state_key("quorum-request", request.as_bytes())
        }
    }
}
pub(crate) fn message_key(seq: Seq) -> rtk_proto::DedupKey {
    crate::wire::state_key("quorum-message", &seq.0.to_be_bytes())
}

/// One condition as the space's sequencer keeps it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Watch {
    pub owner: PrincipalId,
    pub asked: QuorumWatch,
    pub condition: QuorumWake,
}

/// Who acknowledged a message or claimed a request, kept whether or not a condition watches it
/// yet, and the conditions that do.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Presence {
    arrived: BTreeSet<PrincipalId>,
    pub watches: BTreeMap<RequestId, Watch>,
}

impl Presence {
    /// Count `principal`. Whether anything changed.
    pub fn arrive(&mut self, principal: PrincipalId, now: Timestamp) -> bool {
        let new = self.arrived.insert(principal);
        for watch in self.watches.values_mut() {
            watch.condition.record_receipt(now, principal);
        }
        new
    }

    /// Retire the full condition but preserve the decision and the members counted at it.
    pub fn retire(&mut self, now: Timestamp) -> impl Iterator<Item = (Watch, QuorumDecision)> + '_ {
        self.watches
            .extract_if(.., move |_, watch| {
                now >= watch.asked.deadline.saturating_add(KEPT)
            })
            .map(move |(_, mut watch)| {
                let decision = watch.condition.evaluate(now);
                (watch, decision)
            })
    }

    pub fn has_room(&self, owner: PrincipalId) -> bool {
        let own = self.watches.values().filter(|watch| watch.owner == owner);
        own.count() < MAX_WATCHES_OF_ONE && self.watches.len() < MAX_WATCHES
    }

    /// Start a condition with everybody that arrived before it was set.
    pub fn watch(
        &mut self,
        owner: PrincipalId,
        asked: QuorumWatch,
        now: Timestamp,
    ) -> Result<(), rtk_wake::WakeError> {
        let mut condition = QuorumWake::new(
            usize::try_from(asked.required).map_err(|_| rtk_wake::WakeError::InvalidQuorum)?,
            asked.participants.iter().copied(),
            asked.deadline,
        )?;
        for principal in &self.arrived {
            condition.record_receipt(now, *principal);
        }
        self.watches.insert(
            asked.id,
            Watch {
                owner,
                asked,
                condition,
            },
        );
        Ok(())
    }
}
