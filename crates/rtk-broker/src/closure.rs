//! The closures messages burn with (PRD §6.5, §8.4): a space's and a request's.
//!
//! A space's closure (`on-space-close`): what the sequencer keeps of the signed close
//! statement, and what it no longer takes once the statement is sequenced.
//!
//! The statement is the signed header of a control message whose state change is `CloseSpace`.
//! Sequencing it closes the space in the same transaction. From then on the sequencer takes no
//! message, no admission, no policy change, no join request, no registration and no new effect
//! attempt. Members keep reading, reporting, burning and recording the outcome of what they had
//! started, and commits that admit nobody stay possible, because a burn's keys are erased by one
//! (§8.1).
//!
//! A request's closure (`on-operational-close`, `on-dispute-close`) follows from the state changes
//! that signed headers claim. A statement that shortens a message's life counts only from the
//! requester, whom the sequencer knows. A dispute counts from anyone, because it only keeps
//! evidence longer. An acceptance authority the requester named inside the sealed request is
//! unknown here: for its statements the burn follows at the lapse, or at the ceiling.
use rtk_store::PrimaryStore;
use rtk_types::{BurnTrigger, HeaderDigest, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::BrokerResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Closure {
    /// The close statement: the digest of the signed header that carried it.
    pub(crate) statement: HeaderDigest,
    /// When it was sequenced.
    pub(crate) at: Timestamp,
}

pub(crate) fn key() -> rtk_proto::DedupKey {
    crate::wire::state_key("space-closure", b"")
}

pub(crate) async fn load<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
) -> BrokerResult<Option<Closure>> {
    primary
        .read_register(space, key())
        .await?
        .map(|bytes| crate::wire::decode(&bytes))
        .transpose()
}

/// Whether a message burns when the request it belongs to closes.
pub(crate) fn burns_with_request(header: &rtk_proto::PublicHeader) -> bool {
    header.burn_class.triggers.triggers().iter().any(|trigger| {
        matches!(
            trigger,
            BurnTrigger::OnOperationalClose | BurnTrigger::OnDisputeClose
        )
    })
}

/// Where a request's `RequestTimeline` is kept.
pub(crate) fn request_key(request: RequestId) -> rtk_proto::DedupKey {
    crate::wire::state_key("request-timeline", request.as_bytes())
}

/// Set once a message that burns with the request is sequenced, so that closing any other request
/// costs no scan of the log.
pub(crate) fn dependents_key(request: RequestId) -> rtk_proto::DedupKey {
    crate::wire::state_key("request-dependents", request.as_bytes())
}
