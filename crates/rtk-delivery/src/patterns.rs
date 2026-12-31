//! Specified derived patterns (§6.6). These decisions require re-encryption and ledger I/O in
//! the SDK; no broker gets sealed source content through this API.
use crate::{DeliveryError, Result, TaintLineage};
use rtk_types::{
    Confidentiality, ConfidentialityLabel, Discoverability, MessageRef, Outcome, PrincipalId,
    RetentionClass, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FloorState {
    Requested,
    Granted(PrincipalId),
    Yielded,
    RevokedOnTimeout,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorControl {
    state: FloorState,
    deadline: Option<Timestamp>,
    waiting: BTreeSet<PrincipalId>,
}
impl Default for FloorControl {
    fn default() -> Self {
        Self {
            state: FloorState::Requested,
            deadline: None,
            waiting: BTreeSet::new(),
        }
    }
}
impl FloorControl {
    pub fn new() -> Self {
        Self::default()
    }
    pub const fn state(&self) -> FloorState {
        self.state
    }
    pub fn request(&mut self, principal: PrincipalId) {
        self.waiting.insert(principal);
        if !matches!(self.state, FloorState::Granted(_)) {
            self.state = FloorState::Requested;
        }
    }
    pub fn grant(
        &mut self,
        holder: PrincipalId,
        deadline: Timestamp,
        now: Timestamp,
        authority: core::result::Result<(), Outcome>,
    ) -> Result<()> {
        authority?;
        self.tick(now);
        if matches!(self.state, FloorState::Granted(_))
            || !self.waiting.contains(&holder)
            || deadline <= now
        {
            return Err(Outcome::PolicyDenied.into());
        }
        self.waiting.remove(&holder);
        self.state = FloorState::Granted(holder);
        self.deadline = Some(deadline);
        Ok(())
    }
    pub fn yield_floor(&mut self, holder: PrincipalId, now: Timestamp) -> Result<()> {
        if !self.allows(holder, now) {
            return Err(Outcome::Fenced.into());
        }
        self.state = FloorState::Yielded;
        self.deadline = None;
        Ok(())
    }
    pub fn tick(&mut self, now: Timestamp) {
        if self.deadline.is_some_and(|t| now >= t) {
            self.state = FloorState::RevokedOnTimeout;
            self.deadline = None;
        }
    }
    pub fn allows(&self, sender: PrincipalId, now: Timestamp) -> bool {
        self.state == FloorState::Granted(sender) && self.deadline.is_some_and(|at| now < at)
    }
}
/// Authenticated broker actions for the rotating send grant (§6.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FloorAction {
    Enable,
    Disable,
    Request,
    Grant {
        holder: PrincipalId,
        deadline: Timestamp,
    },
    Yield,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorStatus {
    pub floor: Option<FloorControl>,
    pub generation: rtk_types::Generation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevealPhase {
    Committing,
    Revealing,
    Closed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commitment {
    pub digest: [u8; 32],
    pub opening: Option<Vec<u8>>,
    pub withheld: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitRevealRound {
    participants: BTreeSet<PrincipalId>,
    commitments: BTreeMap<PrincipalId, Commitment>,
    commit_deadline: Timestamp,
    reveal_deadline: Timestamp,
    phase: RevealPhase,
}
/// Canonical RCE framing of answer and a 256-bit nonce.
pub fn commit(answer: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let mut bytes = Vec::new();
    rtk_codec::write_bytes(&mut bytes, answer);
    rtk_codec::write_bytes(&mut bytes, nonce);
    rtk_crypto::sha256(&bytes)
}
pub fn verify_opening(digest: [u8; 32], answer: &[u8], nonce: &[u8; 32]) -> bool {
    commit(answer, nonce) == digest
}
impl CommitRevealRound {
    pub fn new(
        participants: BTreeSet<PrincipalId>,
        commit_deadline: Timestamp,
        reveal_deadline: Timestamp,
    ) -> Result<Self> {
        if participants.is_empty() || reveal_deadline <= commit_deadline {
            return Err(Outcome::Malformed.into());
        }
        Ok(Self {
            participants,
            commitments: BTreeMap::new(),
            commit_deadline,
            reveal_deadline,
            phase: RevealPhase::Committing,
        })
    }
    pub const fn phase(&self) -> RevealPhase {
        self.phase
    }
    pub fn commitments(&self) -> &BTreeMap<PrincipalId, Commitment> {
        &self.commitments
    }
    pub fn add_commitment(
        &mut self,
        participant: PrincipalId,
        digest: [u8; 32],
        now: Timestamp,
    ) -> Result<()> {
        if now >= self.commit_deadline {
            return Err(Outcome::TimedOut.into());
        }
        if self.phase != RevealPhase::Committing {
            return Err(Outcome::PolicyDenied.into());
        }
        if !self.participants.contains(&participant) {
            return Err(Outcome::PolicyDenied.into());
        }
        if self.commitments.contains_key(&participant) {
            return Err(Outcome::CasConflict.into());
        }
        self.commitments.insert(
            participant,
            Commitment {
                digest,
                opening: None,
                withheld: false,
            },
        );
        Ok(())
    }
    pub fn begin_reveal(&mut self, now: Timestamp) -> Result<()> {
        if self.phase != RevealPhase::Committing || now >= self.reveal_deadline {
            return Err(Outcome::PolicyDenied.into());
        }
        if now < self.commit_deadline && self.commitments.len() != self.participants.len() {
            return Err(Outcome::PolicyDenied.into());
        }
        self.phase = RevealPhase::Revealing;
        Ok(())
    }
    pub fn open(
        &mut self,
        participant: PrincipalId,
        answer: Vec<u8>,
        nonce: &[u8; 32],
        now: Timestamp,
    ) -> Result<()> {
        if self.phase != RevealPhase::Revealing || now >= self.reveal_deadline {
            return Err(DeliveryError::Invalid(
                "reveal is outside the opening phase",
            ));
        }
        let c = self
            .commitments
            .get_mut(&participant)
            .ok_or(Outcome::NotFound)?;
        if c.opening.is_some() {
            return Err(Outcome::CasConflict.into());
        }
        if !verify_opening(c.digest, &answer, nonce) {
            return Err(DeliveryError::Invalid("opening does not match commitment"));
        }
        c.opening = Some(answer);
        Ok(())
    }
    pub fn close(&mut self, now: Timestamp) -> Result<BTreeSet<PrincipalId>> {
        if now < self.reveal_deadline || self.phase == RevealPhase::Closed {
            return Err(Outcome::PolicyDenied.into());
        }
        let withheld = self
            .participants
            .iter()
            .filter(|p| self.commitments.get(p).is_none_or(|c| c.opening.is_none()))
            .copied()
            .collect();
        for c in self.commitments.values_mut() {
            c.withheld = c.opening.is_none();
        }
        self.phase = RevealPhase::Closed;
        Ok(withheld)
    }
}
#[derive(Clone, Debug)]
pub struct DerivationInput {
    pub source_space: SpaceId,
    pub target_space: SpaceId,
    pub source_label: ConfidentialityLabel,
    pub target_label: ConfidentialityLabel,
    pub source_visibility: Discoverability,
    pub target_visibility: Discoverability,
    pub source_locked: bool,
    pub outside_group: bool,
    pub secret_object: bool,
    pub target_retention: RetentionClass,
    pub sources: Vec<(MessageRef, TaintLineage)>,
    pub consent: core::result::Result<(), Outcome>,
    pub burn: core::result::Result<(), Outcome>,
    pub declassify: core::result::Result<(), Outcome>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivativeCopy {
    pub target_retention: RetentionClass,
    pub source_space: SpaceId,
    pub target_space: SpaceId,
    pub lineage: TaintLineage,
    pub declassification: bool,
}
/// Private plan prevents a weaker copy from being released before its ledger event commits.
#[derive(Clone, Debug)]
pub struct DerivationPlan {
    copy: DerivativeCopy,
}
impl DerivationPlan {
    pub fn requires_declassification(&self) -> bool {
        self.copy.declassification
    }
    pub fn provenance(&self) -> &DerivativeCopy {
        &self.copy
    }
    pub fn ledger_committed(
        self,
        append: core::result::Result<(), Outcome>,
    ) -> Result<DerivativeCopy> {
        append?;
        Ok(self.copy)
    }
}
pub fn cross_post_decision(a: &DerivationInput) -> Result<DerivationPlan> {
    if a.secret_object {
        return Err(Outcome::PolicyDenied.into());
    }
    a.consent.clone()?;
    a.burn.clone()?;
    if a.sources.iter().any(|(r, _)| r.space != a.source_space) {
        return Err(DeliveryError::Invalid(
            "derivative source belongs to another space",
        ));
    }
    if a.source_label == ConfidentialityLabel::HostConfidential
        && a.target_label == ConfidentialityLabel::Transparent
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let lineage = TaintLineage::derive(&a.sources)?;
    let longer = match (lineage.retention.ceiling(), a.target_retention.ceiling()) {
        (Some(x), Some(y)) => y > x,
        (Some(_), None) => true,
        _ => false,
    };
    let weaker = (a.source_label != ConfidentialityLabel::Transparent
        && a.target_label == ConfidentialityLabel::Transparent)
        || (a.source_label == ConfidentialityLabel::HostConfidential
            && a.target_label != ConfidentialityLabel::HostConfidential)
        || (a.source_visibility == Discoverability::Private
            && a.target_visibility == Discoverability::Listed)
        || longer
        || (a.source_locked && a.source_space != a.target_space)
        || a.outside_group;
    if weaker {
        a.declassify.clone()?;
    }
    Ok(DerivationPlan {
        copy: DerivativeCopy {
            target_retention: a.target_retention,
            source_space: a.source_space,
            target_space: a.target_space,
            lineage,
            declassification: weaker,
        },
    })
}
pub fn fork_decision(a: &DerivationInput) -> Result<DerivationPlan> {
    if a.source_space == a.target_space {
        return Err(Outcome::PolicyDenied.into());
    }
    cross_post_decision(a)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SummaryMembership {
    DeclaredMember,
    Undeclared,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SummaryProducer {
    MemberAgent,
    Broker,
}
pub fn derive_summary(
    sources: &[(MessageRef, TaintLineage)],
    membership: SummaryMembership,
    producer: SummaryProducer,
    confidentiality: Confidentiality,
) -> Result<TaintLineage> {
    if membership != SummaryMembership::DeclaredMember
        || (producer == SummaryProducer::Broker && confidentiality == Confidentiality::Sealed)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    TaintLineage::derive(sources)
}
/// Unknown references are missing; a known but not-yet-observed reference can wait to its deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dependency {
    Unknown,
    Pending,
    Arrived,
    Burned,
}
pub fn wait_for(now: Timestamp, deadline: Timestamp, state: Dependency) -> Result<bool> {
    match state {
        Dependency::Burned => Err(Outcome::DependencyBurned.into()),
        Dependency::Arrived => Ok(true),
        Dependency::Unknown => Err(Outcome::DependencyMissing.into()),
        Dependency::Pending if now >= deadline => Err(Outcome::DependencyMissing.into()),
        Dependency::Pending => Ok(false),
    }
}

impl rtk_proto::FrameBody for FloorStatus {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "floor.status";
}
