use std::collections::BTreeMap;

use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use crate::error::{DeliveryError, Result};

/// The checkpoint anchor a succession statement was built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// Last verified sequence.
    pub seq: Seq,
    /// Hash of the checkpoint.
    pub hash: [u8; 32],
}

/// Quorum-signed sequencer succession statement. Signatures are represented by eligible
/// principal IDs; the identity layer verifies their actual signatures before handing this input
/// to the decision core.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessionStatement {
    /// Space.
    pub space: SpaceId,
    /// New sequencer holder.
    pub new_holder: DeviceId,
    /// New generation.
    pub generation: Generation,
    /// Verified anchor.
    pub anchor: Anchor,
    /// Eligible succession principals.
    pub eligible_signers: Vec<PrincipalId>,
    /// Distinct valid signatures.
    pub signatures: Vec<PrincipalId>,
    /// Required quorum.
    pub quorum: usize,
}

impl SuccessionStatement {
    /// Verify eligibility, uniqueness, quorum, and generation.
    pub fn verify(&self, current_generation: Generation, expected_space: SpaceId) -> Result<()> {
        if self.space != expected_space || self.generation <= current_generation || self.quorum == 0
        {
            return Err(DeliveryError::Outcome(Outcome::Fenced));
        }
        let eligible: std::collections::BTreeSet<_> =
            self.eligible_signers.iter().copied().collect();
        let signatures: std::collections::BTreeSet<_> = self.signatures.iter().copied().collect();
        if signatures.len() < self.quorum || !signatures.is_subset(&eligible) {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        Ok(())
    }
}

/// Sequencer view accepted by an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequencerView {
    pub generation: Generation,
    pub holder: DeviceId,
    pub anchor: Option<Anchor>,
}

impl SequencerView {
    /// Apply a verified succession statement.
    pub fn succeed(&mut self, statement: &SuccessionStatement) -> Result<()> {
        statement.verify(self.generation, statement.space)?;
        self.generation = statement.generation;
        self.holder = statement.new_holder;
        self.anchor = Some(statement.anchor);
        Ok(())
    }
    /// Reject an item from a lower generation.
    pub fn accepts(&self, generation: Generation) -> bool {
        generation >= self.generation
    }
}

/// What to do with items issued after the anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorReconciliation {
    RevalidateE1,
    RecomputeRegister,
    ReconcileE2,
    OutcomeUnknownE3,
}

/// Classify post-anchor work.
pub const fn reconcile_after_anchor(
    class: Option<rtk_types::EffectClass>,
    register: bool,
) -> AnchorReconciliation {
    if register {
        AnchorReconciliation::RecomputeRegister
    } else {
        match class {
            Some(rtk_types::EffectClass::E1) | None => AnchorReconciliation::RevalidateE1,
            Some(rtk_types::EffectClass::E2) => AnchorReconciliation::ReconcileE2,
            Some(rtk_types::EffectClass::E3) => AnchorReconciliation::OutcomeUnknownE3,
        }
    }
}

/// Equivocation key `(generation, seq)` and observed item digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Position {
    generation: Generation,
    seq: Seq,
}

/// Detect sequencer equivocation. Detection is verified evidence and pauses automation; it is not
/// a Byzantine-fault-tolerant prevention mechanism.
#[derive(Clone, Debug, Default)]
pub struct EquivocationDetector {
    seen: BTreeMap<Position, [u8; 32]>,
    contradicted: bool,
}

/// Result of observing one sequenced position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EquivocationResult {
    /// The position agrees with the observed history.
    Consistent,
    /// The sequencer showed two different values at one position.
    Contradicted,
}

impl EquivocationDetector {
    /// Observe one item. A differing digest at the same `(g, seq)` is a contradiction.
    pub fn observe(&mut self, generation: Generation, seq: Seq, digest: [u8; 32]) -> Result<()> {
        let position = Position { generation, seq };
        if let Some(previous) = self.seen.get(&position) {
            if previous != &digest {
                self.contradicted = true;
                return Err(DeliveryError::Outcome(Outcome::Unknown));
            }
        } else {
            self.seen.insert(position, digest);
        }
        Ok(())
    }
    /// Whether a position was observed.
    pub fn digest(&self, generation: Generation, seq: Seq) -> Option<[u8; 32]> {
        self.seen.get(&Position { generation, seq }).copied()
    }

    /// Whether the space must pause automation and begin succession.
    pub const fn contradicted(&self) -> bool {
        self.contradicted
    }

    /// Observe a position while retaining a typed contradiction result for drivers.
    pub fn observe_decision(
        &mut self,
        generation: Generation,
        seq: Seq,
        digest: [u8; 32],
    ) -> EquivocationResult {
        match self.observe(generation, seq, digest) {
            Ok(()) => EquivocationResult::Consistent,
            Err(_) => EquivocationResult::Contradicted,
        }
    }
}

/// Minority partition state. Without quorum it cannot sequence, claim, or grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Partition {
    pub has_quorum: bool,
}

impl Partition {
    /// Gate all consequential actions.
    pub const fn can_sequence(&self) -> bool {
        self.has_quorum
    }
    /// Claims and grants share the succession quorum gate.
    pub const fn can_claim_or_grant(&self) -> bool {
        self.has_quorum
    }
}

/// A generation/sequence stamp used on endpoint records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceStamp {
    pub generation: Generation,
    pub seq: Seq,
}

/// Compare stamps; lower generations and duplicate sequence positions are rejected by callers.
pub fn valid_stamp(previous: Option<SequenceStamp>, next: SequenceStamp) -> bool {
    match previous {
        None => true,
        Some(previous) => {
            next.generation > previous.generation
                || (next.generation == previous.generation && next.seq.0 > previous.seq.0)
        }
    }
}
