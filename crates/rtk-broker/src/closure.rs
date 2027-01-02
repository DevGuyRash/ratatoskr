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
//! that signed headers claim. A requester can appoint a sealed authority by commitment.
//! An acceptance or resolution opens it against the actual signer. A dispute can
//! only extend retention. An operator force-close names its journal notice.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control: Option<crate::journal::ControlEntry>,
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
        control: if send.next.controls == Some(seq) {
            let bytes = tx
                .get(Registers, crate::journal::control_key(seq))
                .await?
                .ok_or_else(missing)?;
            Some(crate::wire::decode(&bytes)?)
        } else {
            None
        },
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

/// The close statement in a journaled [`rtk_proto::AuthorityEvent::SpaceClosed`], as the log holds
/// it.
pub(crate) fn statement(
    record: &[u8],
) -> BrokerResult<(rtk_store::SequencedItem, crate::wire::LogRecord)> {
    let record: Record = crate::wire::decode(record)?;
    let item = record.send.item;
    let said = crate::wire::LogRecord::decode(&item.ciphertext)?;
    Ok((item, said))
}

pub(crate) async fn apply(
    tx: &mut impl rtk_store::ApplyTxn,
    space: SpaceId,
    bytes: &[u8],
    slots: Option<&crate::journal::ReplaySlots>,
) -> rtk_store::StoreResult<()> {
    use crate::delivery_outcome::{audience_key, candidates_key};
    use crate::journal::{space_state_key, store_encode, store_invalid};
    use rtk_store::StateTable::Registers;
    let Record {
        send,
        control,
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
    let said = crate::wire::LogRecord::decode(&send.item.ciphertext).map_err(store_invalid)?;
    let mut before = crate::journal::replay_state(tx, seq, slots).await?;
    let digest = said.digest().map_err(store_invalid)?;
    crate::journal::close_at_conflict(tx, &mut before, seq, digest).await?;
    if before.gap.is_none() {
        if before.next_seq != seq {
            return Err(rtk_store::StoreError::EvidenceGap);
        }
        let crate::wire::LogRecord::Message(message) = said else {
            return Err(rtk_store::StoreError::Refused(
                rtk_types::Outcome::Malformed,
            ));
        };
        if !crate::compact::rest_on_heads(tx, seq, slots).await? {
            crate::journal::replay_sender(tx, &message.header, &mut before, slots).await?;
        }
    }
    if before.gap.is_some() {
        // The close still stands. Its record would lie behind the gap, where no reader gets.
        let state = crate::space::merge_replay_state(before, send.next, seq)?;
        tx.put_sequenced(Registers, space_state_key(), state)
            .await?;
        if let Some(closed) = send.closed {
            tx.put_sequenced(Registers, key(), store_encode(&closed)?)
                .await?;
        }
        return Ok(());
    }
    tx.apply_sequenced(send.item, send.recipients, send.acknowledgement)
        .await?;
    // The staging transaction was discarded. Restore both directions of the
    // custody feed along with the pointer to its head, including after a crash.
    if let Some(entry) = control {
        let previous = entry.previous.unwrap_or(rtk_types::Seq(0));
        tx.put_sequenced(
            Registers,
            crate::journal::control_key(seq),
            store_encode(&entry)?,
        )
        .await?;
        tx.put_sequenced(
            Registers,
            crate::journal::next_control_key(previous),
            store_encode(&seq)?,
        )
        .await?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Policy,
            "linked journaled control into custody feed",
            space = space,
            seq = seq
        );
    }
    let state = crate::space::merge_replay_state(before, send.next, seq)?;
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
