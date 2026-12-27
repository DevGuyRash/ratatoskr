use std::collections::BTreeMap;

use rtk_proto::{AncestryDigest, IdempotencyKey};
use rtk_types::{
    DeviceId, DurationMs, Generation, HeaderDigest, Outcome, RequestId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::QuorumStatus;
use crate::error::{DeliveryError, Result};

/// The key used for send deduplication. It deliberately includes the sender device, space, and
/// request; a key from another scope can never suppress a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SendKey {
    /// Sender device scope.
    pub sender_device: DeviceId,
    /// Space scope.
    pub space: SpaceId,
    /// Request scope.
    pub request: RequestId,
    /// Caller supplied idempotency key.
    pub idempotency_key: IdempotencyKey,
}

/// Input to one sequenced send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRequest {
    /// Sender device.
    pub sender_device: DeviceId,
    /// Space being sequenced.
    pub space: SpaceId,
    /// Request served by this message.
    pub request: RequestId,
    /// Scoped send idempotency key.
    pub idempotency_key: IdempotencyKey,
    /// Generation presented by the holder.
    pub generation: Generation,
    /// Holder presented by the caller.
    pub holder: DeviceId,
    /// Header digest, retained in the acceptance record for endpoint deduplication.
    pub header_digest: HeaderDigest,
}

impl SendRequest {
    /// The scoped deduplication key.
    pub const fn key(&self) -> SendKey {
        SendKey {
            sender_device: self.sender_device,
            space: self.space,
            request: self.request,
            idempotency_key: self.idempotency_key,
        }
    }
}

/// A durable acceptance result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acceptance {
    /// Assigned per-space sequence number.
    pub seq: Seq,
    /// Sequencer generation which accepted the send.
    pub generation: Generation,
    /// Header bound to this acceptance.
    pub header_digest: HeaderDigest,
    /// Sequencing time supplied by the driver.
    pub accepted_at: Timestamp,
}

/// Result of an acceptance attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum SequencerDecision {
    /// A new message was accepted and scheduled.
    Accepted(Acceptance),
    /// The scoped key was already accepted; the prior result is returned.
    Deduplicated(Acceptance),
    /// The queue limit was reached. The driver should retry after this delay.
    Overloaded {
        /// Suggested retry delay.
        retry_after: DurationMs,
        /// Current queue depth.
        queue_depth: usize,
    },
}

impl SequencerDecision {
    /// Exact outcome for the sender; the driver acknowledges an accepted decision only after
    /// acceptance, dedup and scheduling are persisted together with synchronous durability.
    pub fn outcome(&self) -> rtk_types::Outcome {
        match self {
            Self::Overloaded { .. } => rtk_types::Outcome::Overloaded,
            _ => rtk_types::Outcome::DurablyQueued,
        }
    }
}

/// Queue policy for a sequencer and its recipient queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencerConfig {
    /// Maximum queued entries before backpressure.
    pub queue_limit: usize,
    /// Delay suggested with `overloaded`.
    pub retry_after: DurationMs,
}

impl Default for SequencerConfig {
    fn default() -> Self {
        Self {
            queue_limit: 1024,
            retry_after: DurationMs::from_secs(1),
        }
    }
}

/// One row from the driver's fenced acceptance/dedup/scheduling projection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredAcceptance {
    pub key: SendKey,
    pub accepted: Acceptance,
    pub scheduled: bool,
}
/// A deterministic per-space sequencer machine. Storage drivers persist the state represented by
/// this value under their row lock; this type performs no I/O and never reads a clock.
#[derive(Clone, Debug)]
pub struct Sequencer {
    space: SpaceId,
    generation: Generation,
    holder: DeviceId,
    next_seq: Seq,
    config: SequencerConfig,
    dedup: BTreeMap<SendKey, Acceptance>,
    schedule: BTreeMap<Seq, SendKey>,
    quorum: QuorumStatus,
}

impl Sequencer {
    /// Snapshot the established holder's acceptance inputs before commit (§15.4).
    pub fn trace_accept(&self, request: SendRequest) -> crate::trace::Input {
        crate::trace::Input::Sequence {
            space: self.space,
            generation: self.generation,
            holder: self.holder,
            next: self.next_seq,
            config: self.config,
            rows: self
                .dedup
                .iter()
                .map(|(&key, &accepted)| StoredAcceptance {
                    key,
                    accepted,
                    scheduled: self.schedule.contains_key(&accepted.seq),
                })
                .collect(),
            request,
        }
    }

    /// Create an empty sequencer. Sequence numbers start at one.
    pub fn new(
        space: SpaceId,
        generation: Generation,
        holder: DeviceId,
        config: SequencerConfig,
    ) -> Self {
        Self {
            space,
            generation,
            holder,
            next_seq: Seq(1),
            config,
            dedup: BTreeMap::new(),
            schedule: BTreeMap::new(),
            quorum: QuorumStatus::Unknown,
        }
    }

    /// Rehydrate from rows read under the sequencer lock, rather than making decisions from a
    /// stale actor cache. The caller discards the mutated snapshot if its transaction aborts.
    pub fn from_stored(
        space: SpaceId,
        generation: Generation,
        holder: DeviceId,
        next_seq: Seq,
        config: SequencerConfig,
        entries: Vec<StoredAcceptance>,
    ) -> Result<Self> {
        if next_seq.0 == 0 {
            return Err(rtk_types::Outcome::Malformed.into());
        }
        let mut result = Self::new(space, generation, holder, config);
        let mut positions = std::collections::BTreeSet::new();
        for row in entries {
            if row.key.space != space
                || row.accepted.generation > generation
                || row.accepted.seq.0 == 0
                || row.accepted.seq >= next_seq
                || !positions.insert(row.accepted.seq)
                || result.dedup.contains_key(&row.key)
            {
                return Err(rtk_types::Outcome::Malformed.into());
            }
            if row.scheduled {
                result.schedule.insert(row.accepted.seq, row.key);
            }
            result.dedup.insert(row.key, row.accepted);
        }
        result.next_seq = next_seq;
        Ok(result)
    }
    /// The space this machine owns.
    pub const fn space(&self) -> SpaceId {
        self.space
    }
    /// Current generation.
    pub const fn generation(&self) -> Generation {
        self.generation
    }
    /// Current holder.
    pub const fn holder(&self) -> DeviceId {
        self.holder
    }
    /// The next sequence to assign.
    pub const fn next_seq(&self) -> Seq {
        self.next_seq
    }
    /// Current queue depth.
    pub fn queue_depth(&self) -> usize {
        self.schedule.len()
    }

    /// Advance the fence to a strictly newer generation and holder.
    pub fn advance_generation(&mut self, generation: Generation, holder: DeviceId) -> Result<()> {
        if generation <= self.generation {
            return Err(DeliveryError::Outcome(rtk_types::Outcome::Fenced));
        }
        self.generation = generation;
        self.holder = holder;
        Ok(())
    }

    /// Federation succession discards the old branch after its verified anchor. The view must
    /// already have accepted quorum signatures; cluster-only lease changes use advance_generation.
    pub fn reconcile_succession(
        &mut self,
        view: &crate::SequencerView,
        holder: DeviceId,
    ) -> Result<()> {
        if view.space() != self.space || view.generation() <= self.generation {
            return Err(rtk_types::Outcome::Fenced.into());
        }
        let anchor = view.anchor().ok_or(rtk_types::Outcome::PolicyDenied)?;
        if anchor.seq >= self.next_seq {
            return Err(rtk_types::Outcome::DependencyMissing.into());
        }
        let next = anchor
            .seq
            .0
            .checked_add(1)
            .ok_or(rtk_types::Outcome::Overloaded)?;
        self.dedup.retain(|_, accepted| accepted.seq <= anchor.seq);
        self.schedule.retain(|seq, _| *seq <= anchor.seq);
        self.next_seq = Seq(next);
        self.generation = view.generation();
        self.holder = holder;
        Ok(())
    }
    /// Quorum is supplied by the lease/succession driver. Minority actors stop sequencing.
    pub fn set_quorum(&mut self, quorum: QuorumStatus) {
        self.quorum = quorum;
    }
    /// A grant must reflect every sequenced authority change. A disconnected
    /// minority cannot validate one even when its local cursor looks current (§18.4).
    pub fn check_grant(&self, applied: Seq, authority_head: Seq) -> Result<()> {
        if self.quorum != QuorumStatus::Established {
            return Err(Outcome::Fenced.into());
        }
        if applied < authority_head || applied >= self.next_seq {
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(())
    }

    /// Scheduling is part of the same acceptance state transition as deduplication.
    pub fn scheduled(&self) -> impl Iterator<Item = (&Seq, &SendKey)> {
        self.schedule.iter()
    }
    /// Propose a send without changing the projection. The driver commits the returned decision
    /// only after its acceptance, deduplication and scheduling transaction is durable.
    pub fn accept(&self, now: Timestamp, request: SendRequest) -> Result<SequencerDecision> {
        if self.quorum != QuorumStatus::Established
            || request.space != self.space
            || request.generation != self.generation
            || request.holder != self.holder
        {
            return Err(DeliveryError::Outcome(rtk_types::Outcome::Fenced));
        }
        if let Some(prior) = self.dedup.get(&request.key()).copied() {
            if prior.header_digest != request.header_digest {
                return Err(Outcome::HeaderMismatch.into());
            }
            return Ok(SequencerDecision::Deduplicated(prior));
        }
        if self.schedule.len() >= self.config.queue_limit {
            return Ok(SequencerDecision::Overloaded {
                retry_after: self.config.retry_after,
                queue_depth: self.schedule.len(),
            });
        }
        let acceptance = Acceptance {
            seq: self.next_seq,
            generation: self.generation,
            header_digest: request.header_digest,
            accepted_at: now,
        };
        Ok(SequencerDecision::Accepted(acceptance))
    }

    /// Apply an accepted proposal after the driver's durable transaction commits.
    pub fn commit(&mut self, request: SendRequest, decision: &SequencerDecision) -> Result<()> {
        if self.quorum != QuorumStatus::Established
            || request.space != self.space
            || request.generation != self.generation
            || request.holder != self.holder
        {
            return Err(DeliveryError::Outcome(Outcome::Fenced));
        }
        match decision {
            SequencerDecision::Accepted(acceptance) => {
                if self.dedup.contains_key(&request.key())
                    || self.schedule.len() >= self.config.queue_limit
                    || acceptance.seq != self.next_seq
                    || acceptance.header_digest != request.header_digest
                    || acceptance.generation != self.generation
                {
                    return Err(Outcome::CasConflict.into());
                }
                let next = acceptance.seq.0.checked_add(1).ok_or(Outcome::Overloaded)?;
                self.next_seq = Seq(next);
                self.schedule.insert(acceptance.seq, request.key());
                self.dedup.insert(request.key(), *acceptance);
            }
            SequencerDecision::Deduplicated(prior) => {
                if self.lookup(&request.key()) != Some(*prior) {
                    return Err(Outcome::CasConflict.into());
                }
            }
            SequencerDecision::Overloaded { .. } => {}
        }
        Ok(())
    }

    /// Mark an accepted entry as drained by the scheduler.
    pub fn drained(&mut self, count: usize) {
        for _ in 0..count.min(self.schedule.len()) {
            self.schedule.pop_first();
        }
    }

    /// Evict deduplication and schedule rows past the security retention bound. Storage drivers
    /// call this while holding the same sequencer lock as acceptance.
    pub fn evict_expired(&mut self, now: Timestamp) -> usize {
        let mut expired = std::collections::BTreeSet::new();
        let mut sequences = std::collections::BTreeSet::new();
        self.dedup.retain(|key, acceptance| {
            let keep =
                now.saturating_since(acceptance.accepted_at) < rtk_types::defaults::DEDUP_RETENTION;
            if !keep {
                expired.insert(*key);
                sequences.insert(acceptance.seq);
            }
            keep
        });
        for seq in sequences {
            self.schedule.remove(&seq);
        }
        expired.len()
    }

    /// Look up a previously accepted scoped key.
    pub fn lookup(&self, key: &SendKey) -> Option<Acceptance> {
        self.dedup.get(key).copied()
    }
}

/// Parent ancestry supplied by a request driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParentAncestry {
    /// Parent request ID.
    pub request: RequestId,
    /// Parent digest.
    pub digest: AncestryDigest,
    /// Parent hop count.
    pub hop_count: u32,
}

/// Validate root/child ancestry and hop bounds at the request boundary.
pub fn validate_ancestry(
    space: &SpaceId,
    request: &RequestId,
    parent: Option<ParentAncestry>,
    provided: AncestryDigest,
    hop_count: u32,
    root_authorized: bool,
    max_hops: u32,
) -> Result<()> {
    if hop_count > max_hops {
        return Err(DeliveryError::Outcome(rtk_types::Outcome::PolicyDenied));
    }
    match parent {
        None => {
            if !root_authorized
                || hop_count != 0
                || provided != AncestryDigest::root(space, request)
            {
                return Err(DeliveryError::Outcome(rtk_types::Outcome::PolicyDenied));
            }
        }
        Some(parent) => {
            if Some(hop_count) != parent.hop_count.checked_add(1)
                || provided != AncestryDigest::child(&parent.digest, request)
            {
                return Err(DeliveryError::Outcome(rtk_types::Outcome::PolicyDenied));
            }
        }
    }
    Ok(())
}

/// Validate a lower-generation item against an endpoint high-water mark.
pub fn accept_generation(high_water: Generation, item: Generation) -> Result<()> {
    if item < high_water {
        Err(DeliveryError::Outcome(rtk_types::Outcome::Fenced))
    } else {
        Ok(())
    }
}

/// Check the header's declared parent against the authenticated local record or remote ancestry
/// receipt the driver supplied; then validate the chained digest and increment.
pub fn validate_header_ancestry(
    header: &rtk_proto::PublicHeader,
    parent: Option<ParentAncestry>,
    root_authorized: bool,
    max_hops: u32,
) -> Result<()> {
    if header.parent_request != parent.map(|p| p.request)
        || header.parent_request == Some(header.request_id)
    {
        return Err(rtk_types::Outcome::PolicyDenied.into());
    }
    validate_ancestry(
        &header.space,
        &header.request_id,
        parent,
        header.ancestry_digest,
        header.hop_count,
        root_authorized,
        max_hops,
    )
}
