//! Broker-side policies over public metadata only (PRD §16.1, §16.3, §15).
use crate::error::{BrokerError, BrokerResult};
use crate::wire::{decode, encode, state_key};
use rtk_crypto::ComputePool;
use rtk_proto::{Card, CardSubject, PublicHeader, Signed};
use rtk_store::{SequencedTxn, StateTable};
use rtk_types::{DurationMs, Outcome, PrincipalId, SpaceId, Timestamp, WakeLevel};
use std::{cmp::Reverse, num::NonZeroUsize, sync::Arc};

/// Additional restrictions. No decision can change signed bytes, grant a wake,
/// name a recipient, bypass the normal rate limits or suppress delivery.
#[derive(Clone, Copy, Debug, Default)]
pub struct Decision {
    pub wake_ceiling: Option<WakeLevel>,
    pub per_minute: Option<u16>,
    /// Live delivery for granted wakes, cursor delivery for everyone else.
    pub cursor_unwoken: bool,
}

/// Only the scope predicates run on the caller. They are trusted operator
/// configuration lookups and must never call guest code.
pub trait MetadataExtension: Send + Sync {
    fn covers(&self, space: SpaceId) -> bool;
    fn decide(&self, header: &PublicHeader) -> Result<Decision, Outcome>;
    fn ranks(&self, space: SpaceId) -> bool;
    /// A page must never compare scores across a generation change.
    fn generation(&self) -> Result<rtk_types::Generation, Outcome>;
    fn score(&self, card: &Card) -> Result<i32, Outcome>;
}

/// An independent, bounded worker. A policy cannot occupy a signature
/// verification slot, an I/O worker or a storage transaction.
pub(crate) struct Policies {
    policy: Arc<dyn MetadataExtension>,
    pool: ComputePool,
}

impl Policies {
    pub fn new(policy: Arc<dyn MetadataExtension>) -> BrokerResult<Self> {
        Ok(Self {
            policy,
            pool: ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::MIN)?,
        })
    }

    pub fn covers(&self, space: SpaceId) -> bool {
        self.policy.covers(space)
    }

    pub async fn decide(&self, header: PublicHeader) -> BrokerResult<Decision> {
        let policy = self.policy.clone();
        self.pool
            .submit(move || policy.decide(&header))?
            .await?
            .map_err(|outcome| BrokerError::from_outcome(&outcome))
    }

    /// Score only listed, matching space cards in the bounded result page.
    /// No query or caller identity reaches a module. Stable ties, unaffected
    /// slots and the entire original order on any failure.
    pub async fn rank(&self, cards: &mut [Signed<Card>]) {
        let mut slots = Vec::new();
        let mut ranked = Vec::new();
        for (index, card) in cards.iter().enumerate() {
            if let CardSubject::Space(space) = card.statement.subject
                && self.policy.covers(space)
                && self.policy.ranks(space)
            {
                slots.push(index);
                ranked.push(card.clone());
            }
        }
        if slots.len() < 2 {
            return;
        }
        let Ok(generation) = self.policy.generation() else {
            return;
        };
        let mut scores = Vec::new();
        for card in ranked {
            let policy = self.policy.clone();
            let Ok(job) = self.pool.submit(move || {
                policy
                    .score(&card.statement)
                    .map(|score| (Reverse(score), card))
            }) else {
                return;
            };
            let Ok(Ok(scored)) = job.await else { return };
            scores.push(scored);
        }
        if self.policy.generation() != Ok(generation) {
            return;
        }
        scores.sort_by_key(|(score, _)| *score);
        for (slot, (_, card)) in slots.into_iter().zip(scores) {
            cards[slot] = card;
        }
    }
}

/// One register per sender in this space. Debit in the acceptance
/// transaction so failed writes and retries cannot spend twice.
pub(crate) async fn debit(
    txn: &mut impl SequencedTxn,
    sender: PrincipalId,
    now: Timestamp,
    limit: u16,
) -> BrokerResult<()> {
    const MINUTE: DurationMs = DurationMs::from_secs(60);
    let key = rate_key(sender);
    let (start, count): (Timestamp, u16) = txn
        .get(StateTable::Registers, key)
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .filter(|(start, _)| now.saturating_since(*start) < MINUTE)
        .unwrap_or((now, 0));
    if count >= limit {
        return Err(BrokerError::Overloaded {
            retry_after: start.saturating_add(MINUTE).saturating_since(now),
        });
    }
    txn.put(StateTable::Registers, key, encode(&(start, count + 1))?)
        .await?;
    Ok(())
}

pub(crate) fn rate_key(sender: PrincipalId) -> rtk_proto::DedupKey {
    state_key("metadata-rate", sender.as_bytes())
}
