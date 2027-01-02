//! Quorum-signed crash-fault succession (§18.2–18.5). It detects equivocation; it is not BFT.
use crate::{DeliveryError, Result};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{BrokerId, Signed, Statement};
use rtk_types::{
    DeviceId, EffectClass, Generation, HasOutcome, Outcome, PrincipalId, Seq, SpaceId,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub seq: Seq,
    pub hash: [u8; 32],
}
/// A replacement attempt within one generation. Only these principals
/// may bind or retire this decision. The number is not a priority.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoterSelection {
    pub voters: BTreeSet<PrincipalId>,
    pub attempt: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessionStatement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<VoterSelection>,
    pub space: SpaceId,
    pub new_broker: BrokerId,
    pub generation: Generation,
    pub anchor: Anchor,
}
/// An eligible device's key and the checkpoint it actually verified, supplied from authenticated
/// roster and checkpoint records. These facts never come from the succession statement itself.
#[derive(Clone, Copy, Debug)]
pub struct SuccessionSigner {
    pub principal: PrincipalId,
    pub key: VerifyingKey,
    pub verified_anchor: Anchor,
}
#[derive(Clone, Debug)]
pub enum SuccessionQuorum {
    Admins {
        principals: BTreeSet<PrincipalId>,
        k: usize,
    },
    Direct {
        first: PrincipalId,
        second: PrincipalId,
    },
    Bridged {
        counterpart: PrincipalId,
        represented: Option<PrincipalId>,
        bridge: PrincipalId,
    },
}
impl SuccessionQuorum {
    /// The distinct eligible principals and the attainable quorum (§18.4).
    pub fn required(&self) -> Result<(BTreeSet<PrincipalId>, usize)> {
        match self {
            Self::Admins { principals, k }
                if *k > principals.len() / 2 && *k <= principals.len() =>
            {
                Ok((principals.clone(), *k))
            }
            Self::Direct { first, second } if first != second => {
                Ok((BTreeSet::from([*first, *second]), 2))
            }
            Self::Bridged {
                counterpart,
                represented,
                bridge,
            } if counterpart != bridge
                && represented.is_none_or(|p| p != *bridge && p != *counterpart) =>
            {
                let mut s = BTreeSet::from([*counterpart]);
                if let Some(p) = represented {
                    s.insert(*p);
                }
                let k = s.len();
                Ok((s, k))
            }
            _ => Err(Outcome::PolicyDenied.into()),
        }
    }
}
#[derive(Clone, Debug)]
pub struct SuccessionPolicy {
    pub space: SpaceId,
    pub generation: Generation,
    pub eligible_brokers: BTreeSet<BrokerId>,
    /// Who may have released a voter from an earlier decision: the name that the decision has for
    /// the server, and the name of the key that the server signs with.
    pub released_by: BTreeSet<(BrokerId, BrokerId)>,
    pub quorum: SuccessionQuorum,
    pub devices: BTreeMap<DeviceId, SuccessionSigner>,
}
/// The named server has durably excluded this exact decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retirement {
    pub decision: SuccessionStatement,
    pub server: VerifyingKey,
    /// Every signed change of the server's keys. The decision can name it by an older one.
    #[serde(with = "serde_bytes")]
    pub changes: Vec<u8>,
}
impl Statement for Retirement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.retired/1", KeyClass::Broker)
    }
}
/// A voter's signature covers the decision and that voter's prior receipt,
/// including its absence. The decision alone is shared by the whole quorum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingVote {
    pub device: DeviceId,
    pub decision: SuccessionStatement,
    pub retirement: Option<Signed<Retirement>>,
}

impl Statement for BindingVote {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.vote/1", KeyClass::Device)
    }
}

pub type SuccessionVote = Signed<BindingVote>;

/// The space that voters open in the place of one whose log has no common end, and the hash that
/// their anchor carries for it. `opening` is a digest of all they compared, so each such decision
/// names a space of its own.
pub fn opened_space(
    opening: &[u8; 32],
) -> std::result::Result<(SpaceId, [u8; 32]), rtk_proto::ProtoError> {
    let mut id = [0; 16];
    id.copy_from_slice(&opening[..16]);
    let space = SpaceId::from_bytes(id);
    let hash = rtk_proto::tagged_digest("ratatoskr.succession.destination/1", &(*opening, space))?;
    Ok((space, hash))
}

/// Every device signature is checked independently; multiple devices of one principal count once.
pub fn verify_succession(
    statement: &SuccessionStatement,
    votes: &[SuccessionVote],
    policy: &SuccessionPolicy,
) -> Result<()> {
    let (eligible, k) = policy.quorum.required()?;
    if let Some(selection) = &statement.selection
        && (selection.voters.len() != k || !selection.voters.is_subset(&eligible))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if statement.space != policy.space
        || Some(statement.generation) != policy.generation.next()
        || !policy.eligible_brokers.contains(&statement.new_broker)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut principals = BTreeSet::new();
    for vote in votes {
        let Some(signer) = policy.devices.get(&vote.statement.device) else {
            continue;
        };
        if !eligible.contains(&signer.principal)
            || statement
                .selection
                .as_ref()
                .is_some_and(|s| !s.voters.contains(&signer.principal))
            || signer.verified_anchor != statement.anchor
            || vote.statement.decision != *statement
        {
            continue;
        }
        if vote.verify(&signer.key).is_err() {
            continue;
        }
        if let Some(receipt) = &vote.statement.retirement {
            let retired = &receipt.statement;
            let old = &retired.decision;
            let server = BrokerId::from_key(&retired.server);
            if receipt.verify(&retired.server).is_err()
                || !policy.released_by.contains(&(old.new_broker, server))
                || old.space != statement.space
                || old.generation != statement.generation
                || old == statement
                || old
                    .selection
                    .as_ref()
                    .is_none_or(|s| !s.voters.contains(&signer.principal))
            {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        principals.insert(signer.principal);
    }
    if principals.len() < k {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}
/// Bounded domain-frame decoder. Structural validity does not authenticate a vote: call
/// `verify_succession` against the current roster and succession policy after decoding.
pub fn decode_succession(bytes: &[u8]) -> Result<Vec<SuccessionVote>> {
    rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: 64 * 1024,
            max_depth: 16,
            max_seq_len: 256,
        },
    )
    .map_err(|e| DeliveryError::from(e.outcome()))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SequencerView {
    space: SpaceId,
    generation: Generation,
    broker: BrokerId,
    anchor: Option<Anchor>,
}
impl SequencerView {
    pub const fn new(space: SpaceId, generation: Generation, broker: BrokerId) -> Self {
        Self {
            space,
            generation,
            broker,
            anchor: None,
        }
    }
    pub const fn space(&self) -> SpaceId {
        self.space
    }
    pub const fn generation(&self) -> Generation {
        self.generation
    }
    pub const fn anchor(&self) -> Option<Anchor> {
        self.anchor
    }
    pub fn succeed(
        &mut self,
        statement: &SuccessionStatement,
        votes: &[SuccessionVote],
        policy: &SuccessionPolicy,
    ) -> Result<()> {
        if policy.space != self.space || policy.generation != self.generation {
            return Err(Outcome::Fenced.into());
        }
        verify_succession(statement, votes, policy)?;
        self.generation = statement.generation;
        self.broker = statement.new_broker;
        self.anchor = Some(statement.anchor);
        Ok(())
    }
    pub fn accepts(&self, broker: BrokerId, generation: Generation) -> bool {
        broker == self.broker && generation == self.generation
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum AnchorReconciliation {
    Retain,
    RevalidateE1,
    RecomputeRegister,
    ReconcileE2,
    OutcomeUnknownE3,
}
pub fn reconcile_after_anchor(
    seq: Seq,
    anchor: Anchor,
    class: Option<EffectClass>,
    register: bool,
    secret_reservation: bool,
) -> AnchorReconciliation {
    if seq <= anchor.seq {
        return AnchorReconciliation::Retain;
    }
    if secret_reservation {
        return AnchorReconciliation::OutcomeUnknownE3;
    }
    if register {
        return AnchorReconciliation::RecomputeRegister;
    }
    match class {
        Some(EffectClass::E2) => AnchorReconciliation::ReconcileE2,
        Some(EffectClass::E3) => AnchorReconciliation::OutcomeUnknownE3,
        _ => AnchorReconciliation::RevalidateE1,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum EquivocationResult {
    Consistent,
    Contradicted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct EquivocationEvidence {
    pub generation: Generation,
    pub seq: Seq,
    pub first: [u8; 32],
    pub second: [u8; 32],
}
#[derive(Clone, Debug, Default)]
pub struct EquivocationDetector {
    seen: BTreeMap<(Generation, Seq), [u8; 32]>,
    contradiction: Option<EquivocationEvidence>,
}
impl EquivocationDetector {
    pub fn observe(
        &mut self,
        generation: Generation,
        seq: Seq,
        digest: [u8; 32],
    ) -> EquivocationResult {
        if let Some(old) = self.seen.get(&(generation, seq)) {
            if old != &digest {
                self.contradiction = Some(EquivocationEvidence {
                    generation,
                    seq,
                    first: *old,
                    second: digest,
                });
            }
        } else {
            if self.seen.len() >= 65_536 {
                self.seen.pop_first();
            }
            self.seen.insert((generation, seq), digest);
        }
        if self.contradiction.is_some() {
            EquivocationResult::Contradicted
        } else {
            EquivocationResult::Consistent
        }
    }
    pub fn contradicted(&self) -> bool {
        self.contradiction.is_some()
    }
    /// Preserve both conflicting digests for owner/operator evidence and succession.
    pub fn evidence(&self) -> Option<EquivocationEvidence> {
        self.contradiction
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SequenceStamp {
    pub generation: Generation,
    pub seq: Seq,
}
pub fn valid_stamp(
    previous: Option<SequenceStamp>,
    next: SequenceStamp,
    anchor: Option<Anchor>,
) -> bool {
    if next.seq.0 == 0 {
        return false;
    }
    match previous {
        None => true,
        Some(old) if next.generation < old.generation => false,
        Some(old) if next.generation == old.generation => next.seq > old.seq,
        Some(_) => anchor.is_some_and(|anchor| next.seq > anchor.seq),
    }
}
