//! Direct-space succession from the intact, jointly verified tip (PRD §§18.2, 18.4, 19, C3).
//! The operator gives the replacement the surviving stores. No request carries a roster.
//! See docs/notes/succession.md for the trust boundary and unsupported recovery cases.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{ComputePool, KeyClass, StatementClass, VerifyingKey};
use rtk_delivery::{
    Anchor, SuccessionPolicy, SuccessionQuorum, SuccessionSigner, SuccessionStatement,
    SuccessionVote, verify_succession,
};
use rtk_identity::MembershipLock;
use rtk_proto::{
    AuthorityEvent, BrokerId, DedupKey, DeliveryAnnotation, JournalHead, Scope, Signed, Statement,
    tagged_digest,
};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalKind, JournalStore, SequencedTxn, SequencerLease, StateTable,
    pending_transfer,
};
use rtk_types::{
    DeviceId, Generation, HeaderDigest, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::journal::{AuthorityData, Journals, SpaceState, policy_key, space_state_key};
use crate::wire::{LogRecord, Roster, decode, encode, state_key};
use crate::{BrokerError, BrokerResult, ServingMode, SpacePolicy};

fn denied() -> BrokerError {
    BrokerError::refused(Outcome::PolicyDenied)
}
fn fenced() -> BrokerError {
    BrokerError::refused(Outcome::Fenced)
}

/// The same rule in the members' sealed policy and the broker's policy projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub origin: BrokerId,
    pub brokers: BTreeSet<BrokerId>,
}

impl Plan {
    pub fn validate(&self, lock: &MembershipLock) -> BrokerResult<()> {
        if !matches!(lock, MembershipLock::Pair { first, second } if first != second)
            || self.brokers.is_empty()
            || self.brokers.len() > 8
            || self.brokers.contains(&self.origin)
        {
            return Err(denied());
        }
        Ok(())
    }
}

/// Only metadata digests travel to voters. A missing or burned position requires a
/// different reconstruction procedure. No item can be silently skipped.
const MAX_ITEMS: usize = 4096;

/// A candidate checkpoint. Both principals independently reconstruct the statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub space: SpaceId,
    pub previous: BrokerId,
    pub successor: VerifyingKey,
    pub authority: JournalHead,
    pub evidence: JournalHead,
    pub history: Vec<[u8; 32]>,
}

pub type Devices = BTreeMap<DeviceId, (PrincipalId, VerifyingKey)>;

/// The voted decision and both signatures, retained through the journal commit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Appointment {
    pub statement: SuccessionStatement,
    pub votes: Vec<SuccessionVote>,
}

/// The successor acknowledges the exact statement only after applying it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed(pub SuccessionStatement);
impl Statement for Installed {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.succession.installed", KeyClass::Broker)
    }
}

fn item(
    space: SpaceId,
    seq: Seq,
    generation: Generation,
    digest: HeaderDigest,
    at: Timestamp,
    epoch: u64,
) -> BrokerResult<[u8; 32]> {
    Ok(tagged_digest(
        "ratatoskr.succession.item",
        &(space, seq, generation, digest, at, epoch),
    )?)
}

impl Proposal {
    /// Check the common parts of the signed annotation. Wake grants and franking tags
    /// can differ between recipients.
    pub fn contains(&self, annotation: &DeliveryAnnotation) -> BrokerResult<bool> {
        let Some(index) = annotation
            .seq
            .0
            .checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
        else {
            return Ok(false);
        };
        Ok(annotation.space == self.space
            && self.history.get(index)
                == Some(&item(
                    self.space,
                    annotation.seq,
                    annotation.generation,
                    annotation.header_digest,
                    annotation.delivered_at,
                    annotation.epoch,
                )?))
    }

    /// Supply the actual policy and devices held locally. The broker uses its fenced
    /// records and an endpoint uses the policy notice and its own MLS group.
    pub fn statement(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
    ) -> BrokerResult<SuccessionStatement> {
        let plan = policy.succession.as_ref().ok_or_else(denied)?;
        plan.validate(&policy.lock)?;
        let successor = BrokerId::from_key(&self.successor);
        let scope = Scope::Space(self.space);
        let generation = self.authority.generation;
        if !plan.brokers.contains(&successor)
            || successor == self.previous
            || self.authority.scope != scope
            || self.evidence.scope != scope
            || generation == Generation(0)
            || self.evidence.generation != generation
            || self.history.is_empty()
            || self.history.len() > MAX_ITEMS
        {
            return Err(denied());
        }
        let MembershipLock::Pair { first, second } = policy.lock else {
            return Err(denied());
        };
        // Both devices must have the entire history of their own stay. No election
        // across a changed electorate or with two devices sharing one voting key.
        let mut keys = devices.values();
        let (Some(a), Some(b), None) = (keys.next(), keys.next(), keys.next()) else {
            return Err(denied());
        };
        if a.1 == b.1 || BTreeSet::from([a.0, b.0]) != BTreeSet::from([first, second]) {
            return Err(denied());
        }
        Ok(SuccessionStatement {
            space: self.space,
            new_broker: successor,
            generation: generation.next().ok_or_else(fenced)?,
            anchor: Anchor {
                seq: Seq(self.history.len() as u64),
                hash: tagged_digest("ratatoskr.succession.direct", &(self, policy, devices))?,
            },
        })
    }

    pub fn verify(
        &self,
        policy: &SpacePolicy,
        devices: &Devices,
        decision: &Appointment,
    ) -> BrokerResult<()> {
        let statement = self.statement(policy, devices)?;
        if decision.statement != statement || decision.votes.len() != 2 {
            return Err(denied());
        }
        let MembershipLock::Pair { first, second } = policy.lock else {
            return Err(denied());
        };
        verify_succession(
            &statement,
            &decision.votes,
            &SuccessionPolicy {
                space: self.space,
                generation: self.authority.generation,
                eligible_brokers: policy
                    .succession
                    .as_ref()
                    .ok_or_else(denied)?
                    .brokers
                    .clone(),
                quorum: SuccessionQuorum::Direct { first, second },
                devices: devices
                    .iter()
                    .map(|(&device, &(principal, key))| {
                        (
                            device,
                            SuccessionSigner {
                                principal,
                                key,
                                verified_anchor: statement.anchor,
                            },
                        )
                    })
                    .collect(),
            },
        )?;
        Ok(())
    }
}

impl Appointment {
    pub(crate) fn event(&self) -> BrokerResult<AuthorityEvent> {
        Ok(AuthorityEvent::SequencerGeneration {
            space: self.statement.space,
            generation: self.statement.generation,
            broker: self.statement.new_broker,
            succession: Some(tagged_digest(
                "ratatoskr.succession.statement",
                &self.statement,
            )?),
        })
    }

    fn lease(&self) -> SequencerLease {
        SequencerLease::new(self.statement.generation, self.statement.new_broker)
    }
}

pub(crate) fn current_key() -> DedupKey {
    state_key("succession.current", &[])
}

struct Source {
    policy: SpacePolicy,
    devices: Devices,
    state: SpaceState,
    roster: Roster,
    previous: BrokerId,
}

fn agrees(applied: JournalHead, head: JournalHead) -> bool {
    applied.scope == head.scope
        && applied.position == head.position
        && applied.hash == head.hash
        && applied.generation <= head.generation
}

async fn source<T: ApplyTxn>(tx: &mut T) -> BrokerResult<Source> {
    let policy: SpacePolicy = decode(&tx.get(policy_key()).await?.ok_or_else(denied)?)?;
    let plan = policy.succession.as_ref().ok_or_else(denied)?;
    let previous = match tx.get(current_key()).await? {
        Some(bytes) => decode::<Appointment>(&bytes)?.statement.new_broker,
        None => plan.origin,
    };
    let state: SpaceState = decode(
        &tx.get_sequenced(StateTable::Registers, space_state_key())
            .await?
            .ok_or_else(fenced)?,
    )?;
    let roster: Roster = decode(
        &tx.get_sequenced(StateTable::Registers, crate::space::roster_key())
            .await?
            .ok_or_else(fenced)?,
    )?;
    if state.policy_generation != policy.generation
        || state.epoch != roster.epoch
        || !roster.departed.is_empty()
        || roster.members.len() != 2
        || !roster.members.values().any(|e| e.joined_at == Seq(0))
    {
        return Err(fenced());
    }
    let mut devices = Devices::new();
    for (&device, entry) in &roster.members {
        let cert = &entry.certificate.statement;
        if device != cert.device
            || entry.principal != cert.principal
            || entry.guest.is_some()
            || entry.rotated_from.is_some()
        {
            return Err(denied());
        }
        devices.insert(device, (cert.principal, cert.device_key));
    }
    Ok(Source {
        policy,
        devices,
        state,
        roster,
        previous,
    })
}

/// Read the candidate from the surviving stores while the predecessor is down.
/// No state is reserved. Installation repeats this read after ordinary journal repair.
pub async fn propose<P: JournalApplier, J: JournalStore>(
    primary: &P,
    authority: &J,
    evidence: &J,
    compute: &ComputePool,
    space: SpaceId,
    successor: VerifyingKey,
) -> BrokerResult<Proposal> {
    Ok(checkpoint(
        primary, authority, evidence, compute, space, successor, None,
    )
    .await?
    .0)
}

async fn checkpoint<P: JournalApplier, J: JournalStore>(
    primary: &P,
    authority: &J,
    evidence: &J,
    compute: &ComputePool,
    space: SpaceId,
    successor: VerifyingKey,
    pending: Option<&Appointment>,
) -> BrokerResult<(Proposal, Source)> {
    let scope = Scope::Space(space);
    let mut auth = authority.head(scope).await?;
    let mut proof = evidence.head(scope).await?;
    if let Some(pending) = pending {
        // The primary changed holder before either journal. A retry can see either
        // fence already advanced but the signed checkpoint still names the old one.
        let installed = pending.statement.generation;
        let original = Generation(installed.0.checked_sub(1).ok_or_else(fenced)?);
        for head in [&mut auth, &mut proof] {
            if head.generation != installed && head.generation != original {
                return Err(fenced());
            }
            head.generation = original;
        }
    }
    if auth.position == 0
        || !agrees(
            primary.applied_head(JournalKind::Evidence, scope).await?,
            proof,
        )
    {
        return Err(fenced());
    }
    let mut tx = primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    if !agrees(tx.head(), auth)
        || tx
            .get_sequenced(StateTable::Registers, pending_transfer())
            .await?
            != pending.map(encode).transpose()?
    {
        return Err(fenced());
    }
    let source = source(&mut tx).await?;
    drop(tx);
    let previous = source.previous;
    let lease = SequencerLease::new(auth.generation, previous);
    if pending.is_none() {
        drop(primary.sequenced(space, lease).await?);
    }
    let count = source.state.next_seq.0.checked_sub(1).ok_or_else(fenced)?;
    if count > MAX_ITEMS as u64 {
        return Err(BrokerError::refused(Outcome::CapabilityAbsent));
    }
    let mut history = Vec::with_capacity(count as usize);
    for n in 1..=count {
        let seq = Seq(n);
        let mut page = primary.read_space_from(space, seq, 1).await?;
        let row = page
            .pop()
            .filter(|row| row.space == space && row.seq == seq && row.generation <= auth.generation)
            .ok_or_else(fenced)?;
        history.push(
            compute
                .submit(move || -> BrokerResult<_> {
                    let record = LogRecord::decode(&row.ciphertext)?;
                    let epoch = match &record {
                        LogRecord::Message(m) => m.epoch,
                        LogRecord::Commit(c) => c.epoch,
                        LogRecord::Notice(n) => n.epoch,
                    };
                    item(
                        space,
                        seq,
                        row.generation,
                        record.digest()?,
                        record.accepted_at(),
                        epoch,
                    )
                })?
                .await??,
        );
    }
    let proposal = Proposal {
        space,
        previous,
        successor,
        authority: auth,
        evidence: proof,
        history,
    };
    proposal.statement(&source.policy, &source.devices)?;
    Ok((proposal, source))
}

/// Recover before starting the listener. Pending decisions live under the primary
/// fence until the authority journal takes over. No operator retry needs the source
/// broker, another ballot or a new generation.
pub(crate) async fn start<P, J>(
    journals: &Journals<P, J>,
    leases: &crate::Leases,
    key: VerifyingKey,
    requested: Option<Appointment>,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if journals.mode() != ServingMode::Serving {
        return if requested.is_some() {
            Err(BrokerError::refused(Outcome::JournalUnavailable))
        } else {
            Ok(())
        };
    }
    let broker = BrokerId::from_key(&key);
    let scopes = journals.authority.scopes().await?;
    let dedicated = scopes
        .iter()
        .filter(|scope| matches!(scope, Scope::Space(_)))
        .count()
        == 1;
    let mut found = false;
    for scope in scopes {
        let Scope::Space(space) = scope else { continue };
        let Some(bytes) = journals.authority_state(scope, policy_key()).await? else {
            continue;
        };
        let policy: SpacePolicy = decode(&bytes)?;
        let request = requested.as_ref().filter(|r| r.statement.space == space);
        found |= request.is_some();
        let current = journals
            .authority_state(scope, current_key())
            .await?
            .map(|bytes| decode::<Appointment>(&bytes))
            .transpose()?;
        if policy.succession.is_none() && current.is_none() && request.is_none() {
            continue;
        }
        let pending = journals
            .primary
            .read_register(space, pending_transfer())
            .await?
            .map(|bytes| decode::<Appointment>(&bytes))
            .transpose()?;
        let owner = current
            .as_ref()
            .map(|a| a.statement.new_broker)
            .or_else(|| policy.succession.as_ref().map(|plan| plan.origin));
        // The builder grants a server access to all its stores. Never carry an
        // unrelated space along with a direct-space appointment.
        if !dedicated && (pending.is_some() || request.is_some()) {
            return Err(BrokerError::refused(Outcome::CapabilityAbsent));
        }
        if let Some(pending) = pending {
            if request.is_some_and(|r| r.statement != pending.statement) {
                return Err(fenced());
            }
            install(journals, leases, key, &pending, true).await?;
        } else if let Some(decision) = request {
            if current
                .as_ref()
                .is_some_and(|c| c.statement == decision.statement)
            {
                // Lost acknowledgment. Never count a different request as a retry.
                if owner != Some(broker) {
                    return Err(fenced());
                }
            } else {
                install(journals, leases, key, decision, false).await?;
            }
        } else if owner.is_some_and(|owner| owner != broker) {
            return Err(fenced());
        }
    }
    if requested.is_some() && !found {
        return Err(denied());
    }
    Ok(())
}

async fn install<P, J>(
    journals: &Journals<P, J>,
    leases: &crate::Leases,
    key: VerifyingKey,
    decision: &Appointment,
    resuming: bool,
) -> BrokerResult<()>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let lease = decision.lease();
    if leases.renew_interval().is_some()
        || leases.holder() != lease.holder
        || BrokerId::from_key(&key) != lease.holder
    {
        return Err(fenced());
    }
    let space = decision.statement.space;
    let scope = Scope::Space(space);
    let (proposal, source) = checkpoint(
        &journals.primary,
        &journals.authority,
        &journals.evidence,
        journals.compute(),
        space,
        key,
        resuming.then_some(decision),
    )
    .await?;
    for (device, (principal, _)) in &source.devices {
        if journals.is_revoked(*principal, *device).await? {
            return Err(denied());
        }
    }
    let previous = SequencerLease::new(proposal.authority.generation, proposal.previous);
    let heads = (proposal.authority, proposal.evidence);
    if decision.votes.len() != 2 {
        return Err(denied());
    }
    let ballot = decision.clone();
    journals
        .compute()
        .submit(move || proposal.verify(&source.policy, &source.devices, &ballot))?
        .await??;
    if !resuming {
        let mut tx = journals.primary.sequenced(space, previous).await?;
        let current = tx
            .get(StateTable::Registers, space_state_key())
            .await?
            .ok_or_else(fenced)?;
        let roster = tx
            .get(StateTable::Registers, crate::space::roster_key())
            .await?
            .ok_or_else(fenced)?;
        if decode::<SpaceState>(&current)? != source.state
            || decode::<Roster>(&roster)? != source.roster
            || journals.authority.head(scope).await? != heads.0
            || journals.evidence.head(scope).await? != heads.1
        {
            return Err(fenced());
        }
        tx.transfer_space(lease.holder, source.state.next_seq, encode(decision)?)
            .await?;
        rtk_env::failpoint!("succession.after_primary").map_err(|_| fenced())?;
    }
    if leases.acquire(scope, previous.generation).await? != lease {
        return Err(fenced());
    }
    journals
        .authority
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    rtk_env::failpoint!("succession.after_authority_fence").map_err(|_| fenced())?;
    journals
        .evidence
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    rtk_env::failpoint!("succession.after_evidence_fence").map_err(|_| fenced())?;
    let event = decision.event()?;
    let expected = encode(decision)?;
    journals
        .commit_authority_data(
            lease,
            &event,
            event.dedup_key()?,
            AuthorityData {
                appointment: Some(Box::new(decision.clone())),
                ..Default::default()
            },
            move |tx| {
                Box::pin(async move {
                    if !agrees(tx.head(), heads.0)
                        || tx
                            .get_sequenced(StateTable::Registers, pending_transfer())
                            .await?
                            != Some(expected)
                    {
                        return Err(rtk_store::StoreError::Fenced);
                    }
                    Ok(())
                })
            },
        )
        .await?;
    rtk_env::failpoint!("succession.after_apply").map_err(|_| fenced())?;
    Ok(())
}
