//! Closures (§6.5, §8.4) and the journal-first send shared by a space's closure
//! and its sealed changes of authority (§12.2, §19).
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

#[derive(Serialize, Deserialize)]
pub(crate) struct Prepared {
    pub closed: Option<Closure>,
    pub item: rtk_store::SequencedItem,
    pub recipients: Vec<rtk_types::DeviceId>,
    pub acknowledgement: Vec<u8>,
    pub next: crate::journal::SpaceState,
}

#[derive(Serialize, Deserialize)]
struct Record {
    send: Prepared,
    candidates: Vec<u8>,
    audience: Vec<u8>,
    rate: Option<(rtk_types::PrincipalId, Vec<u8>)>,
}

pub(crate) async fn prepare(
    tx: &mut impl rtk_store::SequencedTxn,
    send: Prepared,
    limited: Option<rtk_types::PrincipalId>,
) -> BrokerResult<rtk_proto::AuthorityEvent> {
    use crate::delivery_outcome::{audience_key, candidates_key};
    use rtk_store::StateTable::Registers;
    let missing = || crate::BrokerError::Failed("missing staged control state");
    let seq = send.item.seq;
    let record = Record {
        candidates: tx
            .get(Registers, candidates_key(seq))
            .await?
            .ok_or_else(missing)?,
        audience: tx
            .get(Registers, audience_key(seq))
            .await?
            .ok_or_else(missing)?,
        rate: match limited {
            None => None,
            Some(sender) => Some((
                sender,
                tx.get(Registers, crate::metadata::rate_key(sender))
                    .await?
                    .ok_or_else(missing)?,
            )),
        },
        send,
    };
    let space = record.send.item.space;
    let closed = record.send.closed.is_some();
    let record = crate::wire::encode(&record)?;
    Ok(if closed {
        rtk_proto::AuthorityEvent::SpaceClosed { space, record }
    } else {
        rtk_proto::AuthorityEvent::SealedAuthority { space, record }
    })
}

pub(crate) async fn apply(
    tx: &mut impl rtk_store::ApplyTxn,
    space: SpaceId,
    bytes: &[u8],
) -> rtk_store::StoreResult<()> {
    use crate::delivery_outcome::{audience_key, candidates_key};
    use crate::journal::{space_state_key, store_encode, store_invalid};
    use rtk_store::StateTable::Registers;
    let Record {
        send,
        candidates,
        audience,
        rate,
    } = rtk_codec::from_slice(bytes).map_err(store_invalid)?;
    if send.item.space != space {
        return Err(rtk_store::StoreError::Refused(
            rtk_types::Outcome::Malformed,
        ));
    }
    let seq = send.item.seq;
    let current = tx.get_sequenced(Registers, space_state_key()).await?;
    // An older primary can lack ordinary messages that no authority entry
    // can reconstruct. Refuse this suffix through the §19 restore path before
    // publishing a control that no reader can ever reach.
    let before = current
        .as_deref()
        .map(rtk_codec::from_slice::<crate::journal::SpaceState>)
        .transpose()
        .map_err(store_invalid)?
        .unwrap_or_default();
    if before.next_seq != seq {
        return Err(rtk_store::StoreError::EvidenceGap);
    }
    // The staging transaction was rolled back. Advance the same sender chain
    // here for commits that remain legal after closure. Pre-upgrade stores
    // without heads will rebuild from the restored log as usual.
    if tx
        .get_sequenced(Registers, crate::wire::state_key("sender-heads-ready", &[]))
        .await?
        .is_some()
    {
        let crate::wire::LogRecord::Message(message) =
            crate::wire::LogRecord::decode(&send.item.ciphertext).map_err(store_invalid)?
        else {
            return Err(rtk_store::StoreError::Refused(
                rtk_types::Outcome::Malformed,
            ));
        };
        let head = crate::wire::state_key(
            "sender-head",
            message.header.statement.sender_device.as_bytes(),
        );
        let prior = tx.get_sequenced(Registers, head).await?;
        let next = crate::space::next_sender(prior, &message.header).map_err(store_invalid)?;
        tx.put_sequenced(Registers, head, next).await?;
    }
    tx.apply_sequenced(send.item, send.recipients, send.acknowledgement)
        .await?;
    let state =
        crate::space::merge_e1_state(current, store_encode(&send.next)?).map_err(store_invalid)?;
    tx.put_sequenced(Registers, space_state_key(), state)
        .await?;
    if let Some(closed) = send.closed {
        tx.put_sequenced(Registers, key(), store_encode(&closed)?)
            .await?;
        tx.put_sequenced(
            Registers,
            crate::retention_policy::deadline_key(),
            store_encode(&Some(closed.at))?,
        )
        .await?;
    }
    tx.put_sequenced(
        Registers,
        crate::space::grant_head_key(),
        store_encode(&seq)?,
    )
    .await?;
    tx.put_sequenced(Registers, candidates_key(seq), candidates)
        .await?;
    tx.put_sequenced(Registers, audience_key(seq), audience)
        .await?;
    if let Some((sender, debit)) = rate {
        tx.put_sequenced(Registers, crate::metadata::rate_key(sender), debit)
            .await?;
    }
    Ok(())
}
