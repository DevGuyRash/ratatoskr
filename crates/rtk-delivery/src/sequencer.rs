use std::collections::BTreeMap;

use rtk_proto::{AncestryDigest, IdempotencyKey};
use rtk_types::{
    DeviceId, DurationMs, Generation, HeaderDigest, Outcome, RequestId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
#[derive(Clone, Debug)]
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
    queue_depth: usize,
    config: SequencerConfig,
    dedup: BTreeMap<SendKey, Acceptance>,
    schedule: BTreeMap<Seq, SendKey>,
    has_quorum: bool,
}

impl Sequencer {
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
            queue_depth: 0,
            config,
            dedup: BTreeMap::new(),
            schedule: BTreeMap::new(),
            has_quorum: true,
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
        result.queue_depth = result.schedule.len();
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
    pub const fn queue_depth(&self) -> usize {
        self.queue_depth
    }

    /// Replace the observed queue depth after a driver commits or drains entries.
    pub fn set_queue_depth(&mut self, queue_depth: usize) {
        self.queue_depth = queue_depth;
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
        self.queue_depth = self.schedule.len();
        self.next_seq = Seq(next);
        self.generation = view.generation();
        self.holder = holder;
        Ok(())
    }
    /// Quorum is supplied by the lease/succession driver. Minority actors stop sequencing.
    pub fn set_quorum(&mut self, has_quorum: bool) {
        self.has_quorum = has_quorum;
    }
    /// Scheduling is part of the same acceptance state transition as deduplication.
    pub fn scheduled(&self) -> impl Iterator<Item = (&Seq, &SendKey)> {
        self.schedule.iter()
    }
    /// Accept a send. Deduplication is checked before queue pressure so a retry of an already
    /// durable send always returns the original acceptance.
    pub fn accept(&mut self, now: Timestamp, request: SendRequest) -> Result<SequencerDecision> {
        if !self.has_quorum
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
        if self.queue_depth >= self.config.queue_limit {
            return Ok(SequencerDecision::Overloaded {
                retry_after: self.config.retry_after,
                queue_depth: self.queue_depth,
            });
        }
        let next = self
            .next_seq
            .0
            .checked_add(1)
            .ok_or(DeliveryError::Outcome(rtk_types::Outcome::Overloaded))?;
        let acceptance = Acceptance {
            seq: self.next_seq,
            generation: self.generation,
            header_digest: request.header_digest,
            accepted_at: now,
        };
        self.next_seq = Seq(next);
        self.queue_depth = self.queue_depth.saturating_add(1);
        self.schedule.insert(acceptance.seq, request.key());
        self.dedup.insert(request.key(), acceptance);
        Ok(SequencerDecision::Accepted(acceptance))
    }

    /// Mark an accepted entry as drained by the scheduler.
    pub fn drained(&mut self, count: usize) {
        for _ in 0..count.min(self.schedule.len()) {
            self.schedule.pop_first();
        }
        self.queue_depth = self.queue_depth.saturating_sub(count);
    }

    /// Look up a previously accepted scoped key.
    pub fn lookup(&self, key: &SendKey) -> Option<Acceptance> {
        self.dedup.get(key).copied()
    }
}

/// A bounded recipient pointer queue. Once catch-up is entered, individual entries are no longer
/// queued; the recipient reads the space log from its cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientQueue {
    limit: usize,
    depth: usize,
    catch_up: bool,
}

/// Result of queueing one pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueDecision {
    Queued,
    CatchUp,
}

impl RecipientQueue {
    /// Create a bounded queue.
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            depth: 0,
            catch_up: false,
        }
    }
    /// Queue depth.
    pub const fn depth(&self) -> usize {
        self.depth
    }
    /// Whether the recipient is in cursor catch-up mode.
    pub const fn catch_up(&self) -> bool {
        self.catch_up
    }
    /// Enqueue a pointer, switching to catch-up at the limit.
    pub fn enqueue(&mut self) -> QueueDecision {
        if self.catch_up {
            return QueueDecision::CatchUp;
        }
        if self.depth >= self.limit {
            self.catch_up = true;
            self.depth = 0;
            QueueDecision::CatchUp
        } else {
            self.depth += 1;
            QueueDecision::Queued
        }
    }
    /// Consume queued pointers.
    pub fn drain(&mut self, count: usize) {
        self.depth = self.depth.saturating_sub(count);
    }
    /// Leave catch-up after the caller has caught up to the head.
    pub fn caught_up(&mut self) {
        self.catch_up = false;
        self.depth = 0;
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
