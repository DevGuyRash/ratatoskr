//! Who is in a space, as the authority journal keeps it (§19).
//!
//! A removal takes a right away, and a restore never gives one back. So a membership commit is
//! committed journal-first, with everything its acceptance changed: a primary that was put back
//! from a backup gets each later commit in its place in the log and the members that it left. The
//! creator of a space comes with the entry that creates it ([`Creator`]).
//!
//! A broker embedded in a daemon that was restored without an independent store takes no authority
//! event (§5.1). Its commits stay in the primary, as they do for the messages beside them.
use std::collections::BTreeMap;

use rtk_store::{ApplyTxn, StateTable::Registers, StoreError, StoreResult};
use rtk_types::{DeviceId, Outcome, SpaceId};
use serde::{Deserialize, Serialize};

use crate::journal::{
    ReplaySlots, SpaceState, close_at_conflict, replay_sender, replay_state, space_state_key,
    store_encode, store_invalid,
};
use crate::space::{grant_head_key, leaving_key, readmission_key, roster_key, withdrawn_key};
use crate::wire::{Departure, LogRecord, Roster, RosterEntry};

/// What a commit changes in a roster.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Change {
    #[cfg(feature = "gateway-links")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) guest_uses: Vec<rtk_links::tickets::GuestUse>,
    /// The members it added, and the one whose key it rotated.
    pub(crate) members: BTreeMap<DeviceId, RosterEntry>,
    /// The stays it ended.
    pub(crate) departed: BTreeMap<DeviceId, Departure>,
    /// Older stays that the roster has no more room for. They are kept beside it.
    pub(crate) moved: Vec<(DeviceId, Departure)>,
    /// Who held the number of an added device first ([`Roster::first_holders`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) first_holders: BTreeMap<DeviceId, rtk_types::PrincipalId>,
}

impl Change {
    fn apply(&self, roster: &mut Roster) {
        for (device, left) in &self.departed {
            roster.members.remove(device);
            roster.departed.insert(*device, left.clone());
        }
        for (device, _) in &self.moved {
            roster.departed.remove(device);
        }
        roster.first_holders.extend(&self.first_holders);
        for (device, entry) in &self.members {
            roster.members.insert(*device, entry.clone());
        }
    }
}

/// The acceptance of a commit, in an [`rtk_proto::AuthorityEvent::Membership`].
#[derive(Serialize, Deserialize)]
pub(crate) struct Record {
    pub(crate) item: rtk_store::SequencedItem,
    pub(crate) recipients: Vec<DeviceId>,
    #[serde(with = "serde_bytes")]
    pub(crate) acknowledgement: Vec<u8>,
    pub(crate) next: SpaceState,
    pub(crate) change: Change,
    /// The admission key that nobody uses any more after the removal of one who could admit.
    pub(crate) withdrawn: Option<Vec<u8>>,
}

/// The first member of a space and the epoch it began in, beside its first policy.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Creator {
    pub(crate) epoch: u64,
    pub(crate) device: DeviceId,
    pub(crate) entry: RosterEntry,
}

impl Creator {
    /// Make it the only member of a space that has none yet.
    pub(crate) async fn apply(
        self,
        tx: &mut impl ApplyTxn,
        state: &mut SpaceState,
    ) -> StoreResult<()> {
        if tx.get_sequenced(Registers, roster_key()).await?.is_some() {
            return Ok(());
        }
        let roster = Roster {
            epoch: self.epoch,
            members: BTreeMap::from([(self.device, self.entry)]),
            ..Roster::default()
        };
        state.epoch = self.epoch;
        state.roster_version = state.roster_version.saturating_add(1);
        tx.put_sequenced(Registers, roster_key(), store_encode(&roster)?)
            .await
    }
}

pub(crate) async fn apply(
    tx: &mut impl ApplyTxn,
    space: SpaceId,
    bytes: &[u8],
    slots: Option<&ReplaySlots>,
) -> StoreResult<()> {
    let malformed = || StoreError::Refused(Outcome::Malformed);
    let record: Record = rtk_codec::from_slice(bytes).map_err(store_invalid)?;
    if record.item.space != space {
        return Err(malformed());
    }
    let seq = record.item.seq;
    let said = LogRecord::decode(&record.item.ciphertext).map_err(store_invalid)?;
    let digest = said.digest().map_err(store_invalid)?;
    let LogRecord::Commit(commit) = said else {
        return Err(malformed());
    };
    let mut before = replay_state(tx, seq, slots).await?;
    close_at_conflict(tx, &mut before, seq, digest).await?;
    if before.gap.is_none() {
        if before.next_seq != seq {
            return Err(StoreError::EvidenceGap);
        }
        if !crate::compact::rest_on_heads(tx, seq, slots).await? {
            replay_sender(tx, &commit.header, &mut before, slots).await?;
        }
    }
    let mut roster: Roster = tx
        .get_sequenced(Registers, roster_key())
        .await?
        .map(|bytes| rtk_codec::from_slice(&bytes))
        .transpose()
        .map_err(store_invalid)?
        .unwrap_or_default();
    #[cfg(feature = "gateway-links")]
    for guest in &record.change.guest_uses {
        guest.apply(tx).await.map_err(store_invalid)?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "charging a guest use with its journaled Add",
            space,
            seq
        );
    }
    crate::succession::switch::membership(tx, &record.change).await?;
    record.change.apply(&mut roster);
    let mut next = record.next;
    if before.gap.is_none() {
        roster.epoch = next.epoch;
        tx.apply_sequenced(record.item, record.recipients, record.acknowledgement)
            .await?;
        tx.put_sequenced(Registers, grant_head_key(), store_encode(&seq)?)
            .await?;
    } else {
        // Who is a member still counts. But the log ends where the gap begins, so the epoch stays
        // the one that a reader of the log gets to: a later one would tell a device that was away
        // that its own state is an old copy (§4.6), and it is the broker's record that is.
        next.epoch = before.epoch;
    }
    let state = crate::space::merge_replay_state(before, next, seq)?;
    tx.put_sequenced(Registers, space_state_key(), state)
        .await?;
    for (device, left) in &record.change.moved {
        let key = crate::wire::departure_key(*device);
        tx.put_sequenced(Registers, key, store_encode(left)?)
            .await?;
    }
    tx.put_sequenced(Registers, roster_key(), store_encode(&roster)?)
        .await?;
    if let Some(key) = record.withdrawn {
        tx.put_sequenced(Registers, withdrawn_key(), key).await?;
    }
    for device in &commit.removes {
        // A later Add cannot revive the enrollment links of the old stay.
        tx.put_sequenced(
            Registers,
            rtk_proto::enrollment_departure_key(*device),
            store_encode(&seq)?,
        )
        .await?;
        for key in [readmission_key(*device), leaving_key(*device)] {
            tx.delete_sequenced(Registers, key).await?;
        }
    }
    if !commit.removes.is_empty() {
        // A message may have waited only for the acknowledgment of a device that left (§8.4).
        tx.put_sequenced(
            Registers,
            crate::retention_policy::deadline_key(),
            store_encode(&Some(commit.accepted_at))?,
        )
        .await?;
    }
    Ok(())
}
