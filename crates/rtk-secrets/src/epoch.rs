//! E-INV, one-shot commit authorization, V-set barriers, and rollback evidence.
//!
//! Signature, attestation and witness validation are performed by the authority/KT driver.
//! `QuorumEvidence` is their decision input, never a request field accepted from a cell.
use crate::{AuthorizationId, ConfigId, CounterId, Error, ReleaseId, Result};
use rtk_types::{Outcome, PrincipalId, Seq, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Epoch {
    pub config: ConfigId,
    pub counter: u64,
}

impl Epoch {
    /// §7.11 E-INV. Bind the proposed counter to this exact source epoch.
    pub fn command(self, counter: u64) -> Result<[u8; 32]> {
        rtk_proto::tagged_digest("ratatoskr.secret.epoch", &(self, counter))
            .map_err(|_| Error::malformed("epoch"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierSet {
    pub id: ConfigId,
    pub members: BTreeSet<PrincipalId>,
    /// Independence evaluated jointly with witnesses, host and custodian, per A3.
    pub independent: BTreeSet<PrincipalId>,
    pub threshold: usize,
    pub bootstrap: bool,
}
impl VerifierSet {
    pub fn validate(&self) -> Result<()> {
        if self.members.is_empty()
            || self.threshold == 0
            || self.threshold > self.members.len()
            || !self.independent.is_subset(&self.members)
        {
            return Err(Error::policy("invalid V set"));
        }
        if self.bootstrap {
            if self.members.len() != 1 || self.threshold != 1 || !self.independent.is_empty() {
                return Err(Error::policy("bootstrap is one operator-run V"));
            }
        } else if self.independent.is_empty()
            || self.threshold
                <= self.members.len() - self.independent.len() + self.independent.len() / 2
        {
            return Err(Error::bound(rtk_types::Param::VQuorum));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumEvidence {
    pub epoch: Epoch,
    /// Keys verified over this exact command digest in the current regime.
    pub command: [u8; 32],
    pub signers: BTreeSet<PrincipalId>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub id: AuthorizationId,
    pub epoch: Epoch,
    pub command: [u8; 32],
    pub release: Option<ReleaseId>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Redemption {
    Pending,
    Redeemed,
    Expired,
}
impl Redemption {
    fn at_freeze(self) -> Self {
        if self == Self::Pending {
            Self::Expired
        } else {
            self
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AuthorizationRecord {
    authorization: Authorization,
    status: Redemption,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateHeads {
    pub leakage: [u8; 32],
    pub revocation: [u8; 32],
    pub policy: [u8; 32],
    pub releases: [u8; 32],
    pub fingerprints: [u8; 32],
    pub quarantine: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionDigest {
    pub old_epoch: Epoch,
    pub successor: VerifierSet,
    pub heads: StateHeads,
    /// Complete redemption set, including expired outstanding authorizations.
    pub redemptions: BTreeMap<AuthorizationId, Redemption>,
    pub committed_releases: BTreeMap<ReleaseId, [u8; 32]>,
}
impl TransitionDigest {
    pub fn digest(&self) -> Result<[u8; 32]> {
        rtk_proto::tagged_digest("ratatoskr.secret.v-transition", self)
            .map_err(|_| Error::malformed("transition encoding"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierState {
    set: VerifierSet,
    epoch: Epoch,
    authorizations: BTreeMap<AuthorizationId, AuthorizationRecord>,
    releases: BTreeMap<ReleaseId, [u8; 32]>,
    transition: Option<TransitionDigest>,
    configurations: BTreeSet<ConfigId>,
    halted: bool,
}
impl VerifierState {
    pub fn new(set: VerifierSet) -> Result<Self> {
        set.validate()?;
        Ok(Self {
            epoch: Epoch {
                config: set.id,
                counter: 0,
            },
            configurations: BTreeSet::from([set.id]),
            set,
            authorizations: BTreeMap::new(),
            releases: BTreeMap::new(),
            transition: None,
            halted: false,
        })
    }
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
    pub fn halted(&self) -> bool {
        self.halted
    }
    /// How many members a quorum needs in the current regime.
    pub fn threshold(&self) -> usize {
        self.set.threshold
    }
    fn check_quorum(&self, proof: Option<&QuorumEvidence>, command: [u8; 32]) -> Result<()> {
        if self.halted {
            return Err(Error::policy("verifier halted: conflicting anchors"));
        }
        // None means the driver could not obtain the current online quorum; this is
        // the secret budget authority being unreachable, not a signature verdict.
        let p = proof.ok_or_else(|| Error::from(Outcome::SecretBudgetUnreachable))?;
        if p.epoch != self.epoch || p.command != command {
            return Err(Outcome::EpochStale.into());
        }
        if !p.signers.is_subset(&self.set.members) {
            return Err(Error::denied("invalid V quorum proof"));
        }
        if p.signers.len() < self.set.threshold {
            return Err(Outcome::SecretBudgetUnreachable.into());
        }
        Ok(())
    }
    pub fn authorize(
        &mut self,
        id: AuthorizationId,
        command: [u8; 32],
        release: Option<ReleaseId>,
        proof: Option<&QuorumEvidence>,
    ) -> Result<Authorization> {
        self.check_quorum(proof, command)?;
        if self.transition.is_some() {
            return Err(Outcome::EpochStale.into());
        }
        if self.authorizations.contains_key(&id)
            || release.is_some_and(|l| self.releases.contains_key(&l))
        {
            return Err(Error::denied(
                "authorization or logical release already used",
            ));
        }
        let authorization = Authorization {
            id,
            epoch: self.epoch,
            command,
            release,
        };
        self.authorizations.insert(
            id,
            AuthorizationRecord {
                authorization: authorization.clone(),
                status: Redemption::Pending,
            },
        );
        Ok(authorization)
    }
    /// Redeem as part of the same anchored write as the state change it names. Every commit
    /// requires current online evidence, including with no trusted wall clock.
    pub fn redeem(
        &mut self,
        authorization: &Authorization,
        command: [u8; 32],
        proof: Option<&QuorumEvidence>,
    ) -> Result<()> {
        self.check_quorum(proof, command)?;
        if self.transition.is_some() || authorization.epoch != self.epoch {
            return Err(Outcome::EpochStale.into());
        }
        let r = self
            .authorizations
            .get(&authorization.id)
            .ok_or_else(|| Error::denied("unknown authorization"))?;
        if &r.authorization != authorization
            || authorization.command != command
            || r.status != Redemption::Pending
        {
            return Err(Error::denied("authorization consumed or mismatched"));
        }
        if let Some(l) = authorization.release {
            if self.releases.contains_key(&l) {
                return Err(Error::denied("logical release already committed"));
            }
            self.releases.insert(l, command);
        }
        if let Some(r) = self.authorizations.get_mut(&authorization.id) {
            r.status = Redemption::Redeemed;
        }
        Ok(())
    }
    /// The exact transition the current quorum must authorize before the next commit.
    pub fn epoch_command(&self, counter: u64) -> Result<[u8; 32]> {
        self.epoch.command(counter)
    }
    pub fn advance_epoch(&mut self, counter: u64, proof: Option<&QuorumEvidence>) -> Result<()> {
        self.check_quorum(proof, self.epoch_command(counter)?)?;
        if self.transition.is_some() || counter <= self.epoch.counter {
            return Err(Outcome::EpochStale.into());
        }
        self.epoch.counter = counter;
        self.expire_pending();
        Ok(())
    }
    pub fn transition_command(
        &self,
        successor: &VerifierSet,
        heads: &StateHeads,
    ) -> Result<[u8; 32]> {
        rtk_proto::tagged_digest(
            "ratatoskr.secret.transition-begin",
            &(self.epoch, successor, heads),
        )
        .map_err(|_| Error::malformed("transition"))
    }
    /// The exact snapshot to which the custodian and witnesses will commit.
    /// Does not authorize the transition or mutate the live regime.
    pub fn preview_transition(
        &self,
        successor: VerifierSet,
        heads: StateHeads,
    ) -> Result<TransitionDigest> {
        successor.validate()?;
        if self.halted {
            return Err(Error::policy("verifier halted"));
        }
        if self.transition.is_some() {
            return Err(Outcome::EpochStale.into());
        }
        // Config IDs must be chosen so the specified lexicographic epoch order is preserved.
        if successor.id <= self.set.id || self.configurations.contains(&successor.id) {
            return Err(Outcome::EpochStale.into());
        }
        Ok(TransitionDigest {
            old_epoch: self.epoch,
            successor,
            heads,
            redemptions: self
                .authorizations
                .iter()
                .map(|(id, r)| (*id, r.status.at_freeze()))
                .collect(),
            committed_releases: self.releases.clone(),
        })
    }
    fn expire_pending(&mut self) {
        for record in self.authorizations.values_mut() {
            record.status = record.status.at_freeze();
        }
    }
    /// The caller anchors this barrier with the old quorum and independent release witnesses.
    /// No old authorization is redeemable after this mutation, even during digest transfer.
    pub fn begin_transition(
        &mut self,
        successor: VerifierSet,
        heads: StateHeads,
        proof: Option<&QuorumEvidence>,
        witnessed: bool,
    ) -> Result<TransitionDigest> {
        successor.validate()?;
        self.check_quorum(proof, self.transition_command(&successor, &heads)?)?;
        if !witnessed {
            return Err(Error::policy("transition requires witness anchor"));
        }
        let digest = self.preview_transition(successor, heads)?;
        self.expire_pending();
        self.transition = Some(digest.clone());
        Ok(digest)
    }
    /// Adoption proof comes from independently verified single-headed witnesses and the
    /// successor's actual co-signatures over the complete digest.
    pub fn adopt(
        &mut self,
        digest: &TransitionDigest,
        signers: &BTreeSet<PrincipalId>,
        single_head_witnessed: bool,
    ) -> Result<()> {
        if self.halted {
            return Err(Error::policy("verifier halted"));
        }
        if self.transition.as_ref() != Some(digest) {
            self.halted = true;
            return Err(Error::policy("conflicting transition digest"));
        }
        if !single_head_witnessed
            || !signers.is_subset(&digest.successor.members)
            || signers.len() < digest.successor.threshold
        {
            return Err(Error::policy("successor adoption not witnessed"));
        }
        self.set = digest.successor.clone();
        self.epoch = Epoch {
            config: self.set.id,
            counter: 0,
        };
        self.configurations.insert(self.set.id);
        self.transition = None;
        Ok(())
    }
    pub fn observe_conflicting_anchor(&mut self) {
        self.halted = true;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochLease {
    pub start: Epoch,
    pub ttl_epochs: u64,
    pub wall_expires: Option<Timestamp>,
}
impl EpochLease {
    pub fn validate(&self, current: Epoch, trusted_now: Option<Timestamp>) -> Result<()> {
        let end = self
            .start
            .counter
            .checked_add(self.ttl_epochs)
            .ok_or_else(|| Error::from(Outcome::EpochStale))?;
        if self.start.config != current.config
            || current.counter < self.start.counter
            || current.counter >= end
        {
            return Err(Outcome::EpochStale.into());
        }
        if let Some(now) = trusted_now
            && self.wall_expires.is_some_and(|end| now >= end)
        {
            return Err(Outcome::EpochStale.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoredHead {
    pub epoch: Epoch,
    pub sequence: Seq,
    pub digest: [u8; 32],
    pub fencing: u64,
}
/// A mismatch halts this guard permanently. Construct it from the external current anchor.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnchorGuard {
    head: AnchoredHead,
    halted: bool,
}
impl AnchorGuard {
    pub fn new(current: AnchoredHead) -> Self {
        Self {
            head: current,
            halted: false,
        }
    }
    pub fn verify_restore(&mut self, stored: &AnchoredHead) -> Result<()> {
        if self.halted || stored != &self.head {
            self.halted = true;
            return Err(Error::policy("rollback or fork below anchored head"));
        }
        Ok(())
    }
    pub fn require_fence(&self, presented: u64) -> Result<()> {
        if self.halted {
            return Err(Error::policy("anchor halted"));
        }
        if self.head.fencing != presented {
            Err(Outcome::Fenced.into())
        } else {
            Ok(())
        }
    }
    pub fn takeover(&mut self, expected: u64, next: u64, v_online: bool) -> Result<()> {
        if !v_online {
            return Err(Outcome::SecretBudgetUnreachable.into());
        }
        self.require_fence(expected)?;
        if next <= expected {
            return Err(Outcome::Fenced.into());
        }
        self.head.fencing = next;
        Ok(())
    }
    /// The final commit gate for all staged custodian state, including leakage
    /// revisions, slice transfers/reconciliation, twin alarms and reservations.
    /// `digest` covers the complete sealed transaction record, including S_C bytes.
    pub fn commit_command(&self, digest: [u8; 32], epoch: Epoch) -> Result<[u8; 32]> {
        rtk_proto::tagged_digest(
            "ratatoskr.secret.anchored-commit",
            &(&self.head, digest, epoch),
        )
        .map_err(|_| Error::malformed("anchored commit encoding"))
    }
    pub fn commit(
        &mut self,
        presented: u64,
        digest: [u8; 32],
        verifier: &mut VerifierState,
        authorization: &Authorization,
        proof: Option<&QuorumEvidence>,
    ) -> Result<()> {
        self.require_fence(presented)?;
        if verifier.epoch() < self.head.epoch || authorization.release.is_some() {
            return Err(Outcome::EpochStale.into());
        }
        let next = self
            .head
            .sequence
            .0
            .checked_add(1)
            .ok_or_else(|| Error::from(Outcome::EpochStale))?;
        verifier.redeem(
            authorization,
            self.commit_command(digest, verifier.epoch())?,
            proof,
        )?;
        self.head = AnchoredHead {
            epoch: verifier.epoch(),
            sequence: Seq(next),
            digest,
            fencing: presented,
        };
        Ok(())
    }
    pub fn head(&self) -> &AnchoredHead {
        &self.head
    }
    pub fn halted(&self) -> bool {
        self.halted
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareCounterEvidence {
    pub identity: CounterId,
    pub value: u64,
    pub pinned_vendor_attestation: bool,
    pub identity_witnessed: bool,
    pub operator_cannot_reset_or_reissue: bool,
}
impl HardwareCounterEvidence {
    pub fn qualifies(&self) -> bool {
        self.pinned_vendor_attestation
            && self.identity_witnessed
            && self.operator_cannot_reset_or_reissue
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CounterBinding {
    current: HardwareCounterEvidence,
    history_verified: bool,
}
impl CounterBinding {
    pub fn bind(evidence: HardwareCounterEvidence) -> Result<Self> {
        if !evidence.qualifies() {
            return Err(Error::policy("counter not qualified"));
        }
        Ok(Self {
            current: evidence,
            history_verified: true,
        })
    }
    pub fn observe(&mut self, evidence: HardwareCounterEvidence) -> Result<()> {
        if !evidence.qualifies()
            || evidence.identity != self.current.identity
            || evidence.value < self.current.value
        {
            return Err(Error::policy("counter reset or unwitnessed replacement"));
        }
        self.current = evidence;
        Ok(())
    }
    pub fn rebind(
        &mut self,
        next: HardwareCounterEvidence,
        witnessed: bool,
        retiring_final: Option<u64>,
    ) -> Result<()> {
        if !witnessed
            || !next.qualifies()
            || next.identity == self.current.identity
            || retiring_final.is_some_and(|n| n < self.current.value)
        {
            return Err(Error::policy("invalid counter rebinding"));
        }
        self.history_verified &= retiring_final.is_some();
        self.current = next;
        Ok(())
    }
    pub fn history_verified(&self) -> bool {
        self.history_verified
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorGuarantee {
    Available,
    Unavailable(&'static str),
}
pub fn operator_guarantee(
    verifier: &VerifierState,
    proof: Option<&QuorumEvidence>,
    counter: Option<&HardwareCounterEvidence>,
) -> OperatorGuarantee {
    let independent_quorum = proof.is_some_and(|p| {
        verifier.check_quorum(Some(p), p.command).is_ok()
            && verifier.transition.is_none()
            && !verifier.set.independent.is_empty()
            && p.signers.intersection(&verifier.set.independent).count()
                > verifier.set.independent.len() / 2
    });
    if independent_quorum || counter.is_some_and(|c| c.qualifies()) {
        OperatorGuarantee::Available
    } else if !verifier.set.bootstrap {
        OperatorGuarantee::Unavailable(
            "V independence declared. Commits require a signed quorum. This observation carries no current quorum proof.",
        )
    } else {
        OperatorGuarantee::Unavailable(
            "bootstrap exception: Q_L against the operator, commit ordering and anchor integrity unavailable; no independent V quorum or qualified hardware monotonic counter",
        )
    }
}
