use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::sha256;
use rtk_types::{BurnClass, MessageRef, Outcome, PrincipalId, RetentionClass, Timestamp};

use crate::error::{DeliveryError, Result};

/// Floor-control state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloorState {
    Requested,
    Granted(PrincipalId),
    Yielded,
    RevokedOnTimeout,
}

/// A rotating floor controller.
#[derive(Clone, Debug)]
pub struct FloorControl {
    state: FloorState,
    deadline: Option<Timestamp>,
}

impl FloorControl {
    /// New floor state.
    pub const fn new() -> Self {
        Self {
            state: FloorState::Requested,
            deadline: None,
        }
    }
    /// State.
    pub const fn state(&self) -> FloorState {
        self.state
    }
    /// Grant the floor.
    pub fn grant(&mut self, holder: PrincipalId, deadline: Timestamp) -> Result<()> {
        if !matches!(
            self.state,
            FloorState::Requested | FloorState::Yielded | FloorState::RevokedOnTimeout
        ) {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        self.state = FloorState::Granted(holder);
        self.deadline = Some(deadline);
        Ok(())
    }
    /// Yield voluntarily.
    pub fn yield_floor(&mut self, holder: PrincipalId) -> Result<()> {
        if self.state != FloorState::Granted(holder) {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        self.state = FloorState::Yielded;
        self.deadline = None;
        Ok(())
    }
    /// Revoke an expired grant.
    pub fn tick(&mut self, now: Timestamp) {
        if self.deadline.is_some_and(|deadline| now > deadline) {
            self.state = FloorState::RevokedOnTimeout;
            self.deadline = None;
        }
    }
    /// Whether a sender can post.
    pub fn allows(&self, sender: PrincipalId) -> bool {
        matches!(self.state, FloorState::Granted(holder) if holder == sender)
    }
}

impl Default for FloorControl {
    fn default() -> Self {
        Self::new()
    }
}

/// Quorum wake condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumWake {
    Pending,
    Fired,
    ExpiredUnmet,
}

/// Evaluate a k-of-n condition over receipts/claims.
pub fn quorum_wake(
    k: usize,
    eligible: &BTreeSet<PrincipalId>,
    observed: &BTreeSet<PrincipalId>,
    now: Timestamp,
    deadline: Timestamp,
) -> Outcome {
    if observed.intersection(eligible).count() >= k {
        Outcome::Fired
    } else if now > deadline {
        Outcome::ExpiredUnmet
    } else {
        Outcome::Unknown
    }
}

/// Commit-reveal participant record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub participant: PrincipalId,
    pub digest: [u8; 32],
    pub opening: Option<Vec<u8>>,
    pub verified: bool,
    pub withheld: bool,
}

/// Commit-reveal phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevealPhase {
    Committing,
    Revealing,
    Closed,
}

/// A commit-reveal round. Ordinary message bodies never carry the answer during the committing
/// phase; only the digest is exposed.
#[derive(Clone, Debug)]
pub struct CommitRevealRound {
    /// Participants and their commitments.
    pub commitments: BTreeMap<PrincipalId, Commitment>,
    /// Commit deadline.
    pub commit_deadline: Timestamp,
    /// Reveal deadline.
    pub reveal_deadline: Timestamp,
    /// Current phase.
    pub phase: RevealPhase,
}

impl CommitRevealRound {
    /// Create a round.
    pub fn new(commit_deadline: Timestamp, reveal_deadline: Timestamp) -> Result<Self> {
        if reveal_deadline < commit_deadline {
            return Err(DeliveryError::Invalid(
                "reveal deadline precedes commit deadline",
            ));
        }
        Ok(Self {
            commitments: BTreeMap::new(),
            commit_deadline,
            reveal_deadline,
            phase: RevealPhase::Committing,
        })
    }
    /// Add a commitment during the commit phase.
    pub fn add_commitment(
        &mut self,
        participant: PrincipalId,
        digest: [u8; 32],
        now: Timestamp,
    ) -> Result<()> {
        if self.phase != RevealPhase::Committing || now > self.commit_deadline {
            return Err(DeliveryError::Outcome(Outcome::ExpiredUndelivered));
        }
        if self.commitments.contains_key(&participant) {
            return Err(DeliveryError::Outcome(Outcome::CasConflict));
        }
        self.commitments.insert(
            participant,
            Commitment {
                participant,
                digest,
                opening: None,
                verified: false,
                withheld: false,
            },
        );
        Ok(())
    }
    /// Move to revealing once the commit deadline is reached.
    pub fn begin_reveal(&mut self, now: Timestamp) -> Result<()> {
        if now < self.commit_deadline {
            return Err(DeliveryError::Invalid("commit phase is still open"));
        }
        self.phase = RevealPhase::Revealing;
        Ok(())
    }
    /// Verify and store an opening.
    pub fn open(
        &mut self,
        participant: PrincipalId,
        answer: Vec<u8>,
        nonce: &[u8; 32],
        now: Timestamp,
    ) -> Result<()> {
        if self.phase != RevealPhase::Revealing || now > self.reveal_deadline {
            return Err(DeliveryError::Outcome(Outcome::ExpiredUnacknowledged));
        }
        let commitment = self
            .commitments
            .get_mut(&participant)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))?;
        if !verify_opening(commitment.digest, &answer, nonce) {
            return Err(DeliveryError::Outcome(Outcome::TargetMismatch));
        }
        commitment.opening = Some(answer);
        commitment.verified = true;
        Ok(())
    }
    /// Close at the reveal deadline, marking non-openers as `withheld`.
    pub fn close(&mut self, now: Timestamp) -> Result<()> {
        if self.phase != RevealPhase::Revealing || now < self.reveal_deadline {
            return Err(DeliveryError::Invalid("reveal phase is still open"));
        }
        for commitment in self.commitments.values_mut() {
            if commitment.opening.is_none() {
                commitment.withheld = true;
            }
        }
        self.phase = RevealPhase::Closed;
        Ok(())
    }
}

/// Compute `H(answer || nonce)` using canonical length framing.
pub fn commit(answer: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let mut bytes = Vec::new();
    rtk_codec::write_bytes(&mut bytes, answer);
    rtk_codec::write_bytes(&mut bytes, nonce);
    sha256(&bytes)
}

/// Verify an opening against a commitment.
pub fn verify_opening(digest: [u8; 32], answer: &[u8], nonce: &[u8; 32]) -> bool {
    commit(answer, nonce) == digest
}

/// Mark missing openings at the reveal deadline.
pub fn mark_withheld(commitments: &mut [Commitment], now: Timestamp, reveal_deadline: Timestamp) {
    if now > reveal_deadline {
        for commitment in commitments {
            if commitment.opening.is_none() {
                commitment.withheld = true;
            }
        }
    }
}

/// A derived summary retains source taint and the strictest source retention/burn class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedSummary {
    pub sources: BTreeSet<MessageRef>,
    pub retention: RetentionClass,
    pub burn_class: BurnClass,
}

/// Combine source metadata. A broker cannot call this for sealed-space content.
pub fn derive_summary(
    sources: impl IntoIterator<Item = (MessageRef, RetentionClass, BurnClass)>,
) -> Option<DerivedSummary> {
    let mut iter = sources.into_iter();
    let (first_ref, first_retention, first_burn) = iter.next()?;
    let mut result = DerivedSummary {
        sources: BTreeSet::from([first_ref]),
        retention: first_retention,
        burn_class: first_burn,
    };
    for (reference, retention, burn) in iter {
        result.sources.insert(reference);
        result.retention = strictest_retention(result.retention, retention);
        result.burn_class = strictest_burn(result.burn_class, burn);
    }
    Some(result)
}

fn strictest_retention(a: RetentionClass, b: RetentionClass) -> RetentionClass {
    let floor = a.floor().max(b.floor());
    let ceiling = match (a.ceiling(), b.ceiling()) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    };
    RetentionClass::new(floor, ceiling).unwrap_or(a)
}

fn strictest_burn(a: BurnClass, b: BurnClass) -> BurnClass {
    BurnClass::new(
        a.triggers()
            .iter()
            .copied()
            .chain(b.triggers().iter().copied()),
    )
}

/// A causal reference wait outcome.
pub fn wait_for(now: Timestamp, deadline: Timestamp, arrived: bool, burned: bool) -> Outcome {
    if burned {
        Outcome::DependencyBurned
    } else if arrived {
        Outcome::Fired
    } else if now > deadline {
        Outcome::DependencyMissing
    } else {
        Outcome::DurablyQueued
    }
}

/// A fork/cross-post decision. Weaker moves require a declassification right and ledger event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerivationDecision {
    Allowed,
    DeclassificationRequired,
    Refused(Outcome),
}

/// Provenance recorded for a fork or cross-post.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkProvenance {
    /// Source space.
    pub source_space: rtk_types::SpaceId,
    /// Target space.
    pub target_space: rtk_types::SpaceId,
    /// Selected source messages.
    pub sources: BTreeSet<MessageRef>,
    /// Whether a declassification event must be journaled before the copy.
    pub declassification: bool,
}

/// Decide whether a fork can proceed and whether it needs a declassification event.
pub fn fork_decision(
    source_space: rtk_types::SpaceId,
    target_space: rtk_types::SpaceId,
    sources: BTreeSet<MessageRef>,
    source_confidentiality: rtk_types::Confidentiality,
    target_confidentiality: rtk_types::Confidentiality,
    source_policy_allows: bool,
    declassify: bool,
) -> Result<(ForkProvenance, DerivationDecision)> {
    if sources.is_empty() {
        return Err(DeliveryError::Invalid(
            "a fork must select at least one source message",
        ));
    }
    let decision = cross_post_decision(
        source_confidentiality,
        target_confidentiality,
        source_policy_allows,
        declassify,
        false,
    );
    let provenance = ForkProvenance {
        source_space,
        target_space,
        sources,
        declassification: matches!(decision, DerivationDecision::DeclassificationRequired),
    };
    Ok((provenance, decision))
}

pub fn cross_post_decision(
    source_confidentiality: rtk_types::Confidentiality,
    target_confidentiality: rtk_types::Confidentiality,
    source_policy_allows: bool,
    declassify: bool,
    is_secret: bool,
) -> DerivationDecision {
    if is_secret {
        return DerivationDecision::Refused(Outcome::PolicyDenied);
    }
    if !source_policy_allows {
        return DerivationDecision::Refused(Outcome::DeclinedByRecipientPolicy);
    }
    if source_confidentiality == rtk_types::Confidentiality::Sealed
        && target_confidentiality == rtk_types::Confidentiality::Transparent
        && !declassify
    {
        return DerivationDecision::Refused(Outcome::PolicyDenied);
    }
    if source_confidentiality != target_confidentiality {
        if declassify {
            DerivationDecision::DeclassificationRequired
        } else {
            DerivationDecision::Refused(Outcome::PolicyDenied)
        }
    } else {
        DerivationDecision::Allowed
    }
}

/// Track a recurring error fingerprint for the defect-report pattern.
#[derive(Clone, Debug, Default)]
pub struct ErrorWatcher {
    counts: BTreeMap<String, u32>,
}

impl ErrorWatcher {
    /// Record a fingerprint; returns true once it recurs.
    pub fn observe(&mut self, fingerprint: impl Into<String>) -> bool {
        let count = self.counts.entry(fingerprint.into()).or_default();
        *count = count.saturating_add(1);
        *count > 1
    }
    /// Count for a fingerprint.
    pub fn count(&self, fingerprint: &str) -> u32 {
        self.counts.get(fingerprint).copied().unwrap_or_default()
    }
}
