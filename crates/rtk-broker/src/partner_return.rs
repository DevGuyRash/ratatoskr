//! What the stores themselves know about a return from a partner (PRD §19 step 4).
//!
//! A note beside the state says which positions a return has to reach. A backup that is put back
//! into a fresh directory does not have that note, and neither does another member of a cluster. So
//! the evidence journal keeps, in its deployment scope, how far the last return came. Nothing else
//! is written to that scope.
use rtk_proto::{JournalEntry, Scope};
use rtk_store::{JournalStore, SequencerLease, StoreError};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};

use crate::wire::{decode, encode, state_key};
use crate::{BrokerError, BrokerResult};

/// How far a return came.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Step {
    /// A return is about to begin, and the last record is still that of an earlier one. No record
    /// says this: the journal's fence does, see [`COPYING`].
    #[serde(skip)]
    Copying,
    /// The journals may be filled in part, also where older heads find them whole. The digest is
    /// that of the heads they have to reach, so that no other note stands in for this one.
    Begun([u8; 32]),
    /// Both journals are whole through the partner's heads. Requests without a mark may remain.
    Filled,
    /// Every request that the primary of this return left uncertain is marked in the journal. That
    /// holds for primaries that applied this record. Another backup can know further requests.
    Closed,
}

/// Who holds the fence of the scope from before the first copied record of an earlier return until
/// [`Step::Begun`] is there. The copied records have to stay as the partner has them, so nothing
/// can be recorded before or between them. The steps after that carry the server's own name.
pub(crate) const COPYING: rtk_proto::BrokerId =
    rtk_proto::BrokerId::from_bytes(*b"copying records of older returns");

/// What [`Step::Begun`] says of a return through `heads`.
pub(crate) fn begun(heads: &crate::WitnessedHeads) -> BrokerResult<Step> {
    Ok(Step::Begun(rtk_crypto::sha256(&encode(heads)?)))
}

/// `after` is the position before this one, so that each record has its own deduplication key.
#[derive(Serialize, Deserialize)]
struct Record {
    after: u64,
    partner_return: Step,
}

/// The step that `entry` records, or nothing when it is another kind of evidence.
pub(crate) fn step_of(entry: &JournalEntry) -> BrokerResult<Option<Step>> {
    let Ok(record) = decode::<Record>(entry.body()) else {
        return Ok(None);
    };
    if record.after.checked_add(1) != Some(entry.position())
        || entry.scope() != Scope::Deployment
        || entry.dedup_key() != state_key("partner-return", entry.body())
    {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    Ok(Some(record.partner_return))
}

/// How far the last return came, and the position of the record that says so.
pub(crate) async fn last<J: JournalStore>(evidence: &J) -> BrokerResult<Option<(Step, u64)>> {
    let head = evidence.head(Scope::Deployment).await?;
    if head.generation.0 == 0 {
        return Ok(None);
    }
    // Taking the generation that is there changes nothing. Only its holder may.
    let copying = match evidence
        .advance_generation(Scope::Deployment, head.generation, COPYING)
        .await
    {
        Ok(()) => true,
        Err(StoreError::Fenced) => false,
        Err(error) => return Err(error.into()),
    };
    if head.position == 0 {
        return Ok(copying.then_some((Step::Copying, 0)));
    }
    let entries = evidence
        .read_from(Scope::Deployment, head.position, 1)
        .await?;
    match entries.first() {
        Some(entry) if entry.head().hash == head.hash => {
            Ok(step_of(entry)?.map(|step| {
                // The digest of a `Begun` tells an earlier one from that of this return.
                let earlier = copying && !matches!(step, Step::Begun(_));
                (if earlier { Step::Copying } else { step }, head.position)
            }))
        }
        _ => Err(BrokerError::refused(Outcome::JournalUnavailable)),
    }
}

/// Record `step` unless it is the last one already. No other sequencer writes to this scope, so
/// it needs no lease of a cluster: the journal's own fence decides between two that record at once.
pub(crate) async fn record<J: JournalStore>(
    evidence: &J,
    holder: rtk_proto::BrokerId,
    step: Step,
) -> BrokerResult<()> {
    const ATTEMPTS: usize = 8;
    // A stop between the fence and the record must not show the earlier record as the last word.
    let holder = match step {
        Step::Begun(_) => COPYING,
        _ => holder,
    };
    for _ in 0..ATTEMPTS {
        if last(evidence)
            .await?
            .is_some_and(|(recorded, _)| recorded == step)
        {
            return Ok(());
        }
        match append(evidence, holder, step).await {
            Err(BrokerError::Refused(Outcome::Fenced)) => {}
            done => return done,
        }
    }
    Err(BrokerError::refused(Outcome::Fenced))
}

async fn append<J: JournalStore>(
    evidence: &J,
    holder: rtk_proto::BrokerId,
    step: Step,
) -> BrokerResult<()> {
    let head = evidence.head(Scope::Deployment).await?;
    let generation = head.generation.next().ok_or(StoreError::Fenced)?;
    evidence
        .advance_generation(Scope::Deployment, generation, holder)
        .await?;
    crate::mirror::boundary("fenced")?;
    if step == Step::Filled {
        crate::mirror::boundary("fill_fence")?;
    }
    let body = encode(&Record {
        after: head.position,
        partner_return: step,
    })?;
    evidence
        .append_cas(
            Scope::Deployment,
            head.position + 1,
            SequencerLease::new(generation, holder),
            head.hash,
            state_key("partner-return", &body),
            body,
        )
        .await?;
    Ok(())
}

/// The journals were filled in part, and nothing here says up to where they have to reach.
pub(crate) fn unfinished() -> BrokerError {
    BrokerError::Config("a return from a partner began to fill these journals and did not finish, and this directory has no note that says how far they have to reach, so entries may be missing and nothing is served. Repeat the return on the restored copy, from the same partner or file: `rtkd server resume --dir DIR --original-is-gone` with --from-peer or --from-mirror, or `rtk-broker --recover-journals` or `--import-journals`. Keep the journals as they are".into())
}

/// Marks are evidence, and a cluster lets nobody write evidence without its majority (§18.3).
pub(crate) fn needs_majority(requests: usize) -> BrokerError {
    BrokerError::Config(format!(
        "this return from a partner leaves {requests} requests with an uncertain outcome, listed in partner-gaps.txt. Their marks need the majority of the cluster, which a member cannot reach before it serves. Nothing is served and nothing is lost, and the start can be repeated, but this version cannot finish such a return in a cluster. Keep every member off, and keep the primary, both journals, this directory and each member's latest Raft state"
    ))
}
