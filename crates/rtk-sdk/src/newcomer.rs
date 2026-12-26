//! What a newly admitted device holds, and how sure it is of it (PRD §7.7, §11.3, §12.1–§12.3,
//! §6.14, §4.10).
//!
//! The members of a space hold state that is a function of its sequenced log: the policy bundle
//! with its authority snapshots, named roles, grants and revocations, the andons in force, the
//! attached bridges, and in a space with calls the call and the speaking policy. A device admitted later cannot read that
//! log, so its committer hands it the state with the Welcome. This module owns that handoff and
//! the rule that keeps one member's word from standing for the group's. The design, and every
//! adversary and absence case walked through it, is in `docs/notes/newcomer-state.md`.
//!
//! * **Handoff.** The committer of an Add signs the state as it stands right after the Add and
//!   seals it under an exporter key of the new epoch. The newcomer refuses a Welcome without it,
//!   verifies every document in it as a receiver on the live path would (signatures, bindings,
//!   bounds), and installs it. It replaces whatever the older, separately signed invitation said.
//! * **Unchecked, then confirmed.** An admission is *open* until a holder other than its source
//!   confirms the state. While its own is open a device's hold on the space is `unchecked` in the
//!   sense of §7.7: shown, never presented as verified, and work continues. The one thing it may
//!   not do is vouch for the state to others.
//! * **Anchors.** The broker sequences a sealed message only in the epoch it is framed in, so once
//!   the commit that starts epoch `k` is sequenced nothing can change the state at the start of
//!   `k`. Every member keeps the digest of that cut, and an anchor is a holder's sequenced
//!   statement of one. It stays true whatever is sequenced after it, so no race voids it.
//! * **Every receiver judges every anchor alike.** One that differs from the receiver's own digest
//!   is authenticated conflicting evidence: the space is `contradicted` there (§7.7), and a
//!   receiver that itself holds confirmed state first states its own digest, so that a newcomer
//!   misled by others learns of the conflict. One that agrees confirms every open admission up to
//!   its epoch whose source it is not.
//! * **A sole holder defines the state.** When no other holder is left that an admission could be
//!   checked against, there is nothing it could differ from, and it is confirmed.
//!
//! Which admissions are open is itself part of the state, changed only by commits and anchors, so
//! every member agrees on it.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{AeadKey, AeadNonce, KeyClass, StatementClass, VerifyingKey};
use rtk_mls::{ExporterPurpose, Group};
use rtk_proto::{ControlPayload, DeviceCertificate, Payload, Signed};
use rtk_types::{DeviceId, DurationMs, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::andon::{Andon, AndonScope};
use crate::endpoint::{Ctx, with_mls, with_mls_read};
use crate::outbox::{self, EntryState};
use crate::space::{self, PolicyStatement, SpacePolicy, SpaceState};
use crate::store::Tx;
use crate::{Compose, Endpoint, OutboxId, PrincipalFacts, Result};

/// The sealed control carrying a holder's digest of the state at the start of an epoch.
pub(crate) const ANCHOR_CONTROL: &str = "rtk-sdk.state-anchor/1";
/// The sealed control in which a device whose admission is open asks for an anchor.
pub(crate) const REQUEST_CONTROL: &str = "rtk-sdk.state-request/1";

/// Open admissions, by `space ‖ device`.
const ADMISSION: &str = "newcomer-admission";
/// This device's epoch-start digests and its own latest anchor, by space.
const VIEW: &str = "newcomer-view";
/// Spaces where this device looks for anchors it owes once the current item is applied.
const DUE: &str = "newcomer-due";
/// The signed handoff behind this device's open admission, kept as evidence, by space.
const HANDOFF: &str = "newcomer-handoff";
/// The anchor that states this device's side of a contradiction, by space.
const EVIDENCE: &str = "newcomer-evidence";

/// A control of another member whose content never reached this device, by space.
const GAPS: &str = "newcomer-gaps";

/// How many epoch starts a device keeps: an anchor may name any of them.
const EPOCHS: u64 = 64;
/// How many principals answer an admission without being asked. Each request widens the circle
/// fourfold, so absent holders are passed over without every member answering every admission.
const ANSWERING: usize = 3;
/// The least sequenced time between two requests of one device that count.
const REQUEST_GAP: DurationMs = DurationMs::from_mins(1);
/// How long a device waits for an unasked anchor, and between its requests.
const PATIENCE: DurationMs = DurationMs::from_mins(5);
/// How long a device that missed a control waits before it asks again: those who could tell may be gone.
fn patience(asked: u32) -> DurationMs {
    let doubled = PATIENCE.as_millis() << asked.saturating_sub(1).min(8);
    DurationMs::from_millis(doubled)
}
/// What a receiver accepts of an anchor or a request.
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 4096,
    max_depth: 4,
    max_seq_len: MISSED,
};
/// How many missed controls a device keeps and names one by one.
const MISSED: usize = 256;

/// An admission no second holder has confirmed yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Admission {
    /// The position of the Add commit.
    seq: Seq,
    /// The epoch it started.
    epoch: u64,
    /// The device that committed it and handed over the state, and its principal.
    committer: DeviceId,
    source: PrincipalId,
    /// How often the device asked for an anchor, and when it last did.
    asked: u32,
    asked_at: Option<Timestamp>,
}

/// The state every member derives from the log, in full. Its digest at an epoch's start is what
/// an anchor names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    requests: crate::request_close::Snapshot,
    /// Later devices inherit the original pair opening, even on readmission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paired_at: Option<Timestamp>,
    policy: SpacePolicy,
    statement: Signed<PolicyStatement>,
    /// Policy changes sequenced and waiting for the commit that carries their group policy.
    pending: BTreeMap<DeviceId, crate::space_management::Change>,
    /// The audited record of each named role's current version.
    audits: BTreeMap<String, rtk_policy::RoleEditRecord>,
    andons: BTreeMap<AndonScope, Andon>,
    /// Requests to leave: they decide who may commit a Remove.
    leaving: BTreeMap<PrincipalId, crate::space_management::LeaveRequest>,
    /// The call and speaking-policy state, in a space with calls.
    #[serde(with = "serde_bytes")]
    calls: Option<Vec<u8>>,
    admissions: BTreeMap<DeviceId, Admission>,
    /// Last sequenced derivative decisions, including withdrawals (§12.9).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    derivatives: BTreeMap<PrincipalId, rtk_policy::ConsentProjection>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    bridge_admissions: BTreeMap<DeviceId, crate::let_in::Binding>,
    /// The bridges attached to the space, and those whose attachment ended before its expiry.
    bridges: BTreeMap<rtk_types::RegistrationId, crate::bridge_approval::HeldAttachment>,
}
impl State {
    fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest("ratatoskr.sdk.space-state", self)?)
    }
}

/// The state right after the Add at `commit`, for the device it admitted, signed by the
/// committer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Handoff {
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
    state: State,
    /// The identity facts of principals who signed a document in the state and left since: the
    /// newcomer could not check their signatures without them. Each authenticates itself.
    departed: Vec<PrincipalFacts>,
    /// Label inputs at admission, including the newcomer's own sequenced declaration.
    /// Older personal invitations carried only an invitation-time snapshot.
    labels: Option<crate::LabelStateSnapshot>,
    /// How the roots of its members' orgs came to be the ones they are: a newcomer may have been
    /// installed before. Each authenticates itself.
    roots: Vec<crate::trust::OrgRootStatement>,
    /// The controls the committer missed, so that the newcomer misses them too.
    missed: Missed,
}
impl rtk_proto::Statement for Handoff {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.state-handoff", KeyClass::Device)
    }
}

/// The controls a device went on without having read or judged, up to some cut. Each may have been
/// one of the space's own state, so its state may be behind the members'.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Missed {
    named: BTreeSet<Seq>,
    /// Whether there were more than it keeps by name.
    more: bool,
}
impl Missed {
    fn is_empty(&self) -> bool {
        self.named.is_empty() && !self.more
    }
}

/// The body of an anchor: the digest of the state at the start of `epoch`, and the controls sequenced
/// before it that its sender missed.
///
/// What a sender misses never costs anybody else anything. An anchor that names something and differs
/// accuses nobody. One that names something and agrees is as good as any: two members that came to
/// the same state apart from each other hold what the members hold, unless the host kept the same
/// change from both, and then whoever has it stops them without a word against them.
#[derive(Serialize, Deserialize)]
struct Anchor {
    epoch: u64,
    digest: [u8; 32],
    missed: Missed,
}

/// A missed control as this device keeps it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Gap {
    /// The epoch it was missed in: only a later cut shows whether anything is missing.
    epoch: u64,
    /// Another principal held the same state at a later cut. It may have missed the same control.
    agreed: bool,
}
/// Every control this device missed and did not learn to be nothing of the state.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Gaps {
    missed: BTreeMap<Seq, Gap>,
    /// Those past the limit, as the first of them and the latest gap.
    rest: Option<(Seq, Gap)>,
    asked: u32,
    asked_at: Option<Timestamp>,
}
impl Gaps {
    fn all(&self) -> impl Iterator<Item = (Seq, &Gap)> {
        let missed = self.missed.iter().map(|(seq, gap)| (*seq, gap));
        missed.chain(self.rest.iter().map(|(seq, gap)| (*seq, gap)))
    }
    /// Those that may be missing from the state at the start of `epoch`.
    fn before(&self, epoch: u64) -> Missed {
        let named = self.missed.iter().filter(|(_, gap)| gap.epoch < epoch);
        Missed {
            named: named.map(|(seq, _)| *seq).collect(),
            more: self.rest.is_some_and(|(_, gap)| gap.epoch < epoch),
        }
    }
    fn add(&mut self, seq: Seq, epoch: u64) {
        let gap = Gap {
            epoch,
            agreed: false,
        };
        if self.missed.len() < MISSED {
            self.missed.insert(seq, gap);
        } else {
            let first = self.rest.map_or(seq, |(first, _)| first);
            self.rest = Some((first, gap));
        }
        // Something new to ask about.
        self.asked = 0;
    }
    /// An anchor of the cut at `epoch` agrees with this device's own state and names `missed`. What
    /// its sender did receive changed nothing, or the two states would differ.
    fn agree(&mut self, epoch: u64, missed: &Missed, another: bool) {
        if !missed.more {
            self.missed
                .retain(|seq, gap| gap.epoch >= epoch || missed.named.contains(seq));
            self.rest = self
                .rest
                .filter(|(_, gap)| gap.epoch >= epoch || !missed.named.is_empty());
        }
        let rest = self.rest.iter_mut().map(|(_, gap)| gap);
        for gap in self.missed.values_mut().chain(rest) {
            gap.agreed |= another && gap.epoch < epoch;
        }
    }
    /// The first one nobody has agreed about since.
    fn open(&self) -> Option<(Seq, &Gap)> {
        self.all().find(|(_, gap)| !gap.agreed)
    }
}
fn gaps(tx: &Tx<'_>, space: SpaceId) -> Result<Gaps> {
    Ok(tx.get(GAPS, space.as_bytes())?.unwrap_or_default())
}
/// Whether this device missed a control of `space` that may have been one of its state.
pub(crate) fn misses_any(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(gaps(tx, space)?.all().next().is_some())
}

/// Whether this device missed a control of `space` and nobody has been seen to hold the same state
/// since. Any member can cause that by one control that opens for nobody. It ends when the members
/// compare after the next membership change, the removal of that member among them.
pub(crate) fn may_be_behind(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(gaps(tx, space)?.open().is_some())
}

/// This device's own bookkeeping, which no digest covers.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct View {
    starts: BTreeMap<u64, [u8; 32]>,
    /// This device's latest anchor and the epoch it names.
    anchored: Option<(OutboxId, u64)>,
}

/// How sure this device is that it holds the space's state as the members do (§7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateConfirmation {
    /// It derived the state itself, or a holder other than the one that handed it over agreed.
    Confirmed,
    /// It works with the state `source` handed it when it was admitted at `since`; nobody else
    /// has confirmed that state yet. With this device's own principal as the source: a control at
    /// `since` never reached it, and nobody has confirmed since that it misses nothing.
    Unchecked { source: PrincipalId, since: Seq },
}

fn key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

fn admission(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<Option<Admission>> {
    tx.get(ADMISSION, &key(space, device))
}

/// The open admissions of `space`, by device.
fn admissions(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeMap<DeviceId, Admission>> {
    tx.scan::<Admission>(ADMISSION, space.as_bytes())?
        .into_iter()
        .map(|(key, admission)| {
            let device: [u8; 16] = crate::store::exact(&key[16..], "admission key")?;
            Ok((DeviceId::from_bytes(device), admission))
        })
        .collect()
}

fn view(tx: &Tx<'_>, space: SpaceId) -> Result<View> {
    Ok(tx.get(VIEW, space.as_bytes())?.unwrap_or_default())
}

/// How sure this device is of its state in `space`.
pub(crate) fn confirmation(ctx: &Ctx<'_>, space: SpaceId) -> Result<StateConfirmation> {
    Ok(match admission(ctx.tx, space, ctx.inner.device)? {
        Some(open) => StateConfirmation::Unchecked {
            source: open.source,
            since: open.seq,
        },
        None => match gaps(ctx.tx, space)?.open() {
            Some((since, _)) => StateConfirmation::Unchecked {
                source: ctx.principal()?,
                since,
            },
            None => StateConfirmation::Confirmed,
        },
    })
}

/// A control of another member arrived without its content (the host withheld or damaged it, or it
/// burned or passed the retention ceiling before this device read it), or was signed with a key this
/// device does not know and others may ([`Ctx::unjudged`]).
pub(crate) fn missed(ctx: &mut Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    if space::load(ctx.tx, space)?.state != SpaceState::Active {
        return Ok(());
    }
    let epoch = with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?.epoch))?;
    let mut gaps = gaps(ctx.tx, space)?;
    gaps.add(seq, epoch);
    ctx.tx.put(GAPS, space.as_bytes(), &gaps)
}

/// How many bytes the state of `space` encodes to.
pub(crate) fn state_size(ctx: &Ctx<'_>, space: SpaceId) -> Result<usize> {
    Ok(rtk_codec::to_vec(&capture(ctx, space)?)?.len())
}

fn capture(ctx: &Ctx<'_>, space: SpaceId) -> Result<State> {
    let record = space::load(ctx.tx, space)?;
    let mut audits = BTreeMap::new();
    for (name, signed) in &record.policy.roles {
        if let Some(audit) = crate::governance::audit(ctx.tx, &signed.statement)? {
            audits.insert(name.clone(), audit);
        }
    }
    Ok(State {
        requests: crate::request_close::snapshot(ctx.tx, space)?,
        paired_at: record.paired_at,
        pending: crate::space_management::pending_changes(ctx.tx, space)?,
        audits,
        andons: crate::andon::held(ctx.tx, space)?,
        leaving: crate::space_management::leaving(ctx.tx, space)?,
        #[cfg(feature = "calls")]
        calls: crate::calls::snapshot::capture(ctx, space)?,
        #[cfg(not(feature = "calls"))]
        calls: None,
        admissions: admissions(ctx.tx, space)?,
        derivatives: ctx
            .tx
            .scan::<rtk_policy::ConsentProjection>(crate::derivation::CONSENT, &[])?
            .into_iter()
            .filter_map(|(_, p)| (p.space == space).then_some((p.principal, p)))
            .collect(),
        bridge_admissions: crate::let_in::bindings(ctx.tx, space)?,
        bridges: crate::bridge_approval::held(ctx.tx, space)?,
        statement: record.policy_statement,
        policy: record.policy,
    })
}

/// Whether nothing is left that the admission of `device` could be checked against: every other
/// device in `roster`, the holders whose word counts ([`crate::join_link::holders`]), belongs to its source or is itself an open admission no older than it.
fn sole(
    roster: &[DeviceCertificate],
    open: &BTreeMap<DeviceId, Admission>,
    device: DeviceId,
    of: &Admission,
) -> bool {
    roster.iter().all(|member| {
        member.device == device
            || member.principal == of.source
            || open
                .get(&member.device)
                .is_some_and(|other| other.seq >= of.seq)
    })
}

/// The principals whose word an admission rests on already: its committer's and, while the
/// committer's own admission is open, those behind it.
fn sources(open: &BTreeMap<DeviceId, Admission>, of: &Admission) -> BTreeSet<PrincipalId> {
    let mut sources = BTreeSet::from([of.source]);
    let mut committer = of.committer;
    // Every step goes to an older admission; the bound only guards a forged cycle.
    for _ in 0..open.len() {
        let Some(behind) = open.get(&committer) else {
            break;
        };
        sources.insert(behind.source);
        committer = behind.committer;
    }
    sources
}

/// Confirm every open admission nothing is left to check against, oldest first: a confirmed
/// device is a holder the younger ones can be checked against.
fn settle(roster: &[DeviceCertificate], open: &mut BTreeMap<DeviceId, Admission>) {
    let mut order: Vec<_> = open.iter().map(|(device, a)| (a.seq, *device)).collect();
    order.sort_unstable();
    for (_, device) in order {
        if let Some(of) = open.get(&device).copied()
            && sole(roster, open, device, &of)
        {
            open.remove(&device);
        }
    }
}

/// Store `open` as the space's open admissions, noting what that changes here.
fn put_admissions(
    ctx: &Ctx<'_>,
    space: SpaceId,
    open: &BTreeMap<DeviceId, Admission>,
) -> Result<()> {
    for (device, _) in admissions(ctx.tx, space)? {
        if open.contains_key(&device) {
            continue;
        }
        ctx.tx.delete(ADMISSION, &key(space, device))?;
        if device == ctx.inner.device {
            ctx.tx.delete(HANDOFF, space.as_bytes())?;
            // The label may drop what it assumed while the speaking policy was unchecked.
            ctx.tx
                .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
        }
    }
    for (device, admission) in open {
        ctx.tx.put(ADMISSION, &key(space, *device), admission)?;
    }
    ctx.tx.put(DUE, space.as_bytes(), &())
}

/// A commit was applied in full: follow the admissions it opened and closed, and keep the digest
/// of the state that starts the new epoch. A device readmitted with a fresh leaf (§4.6) is in both
/// `adds` and `removes`. `own` is the commit's entry if this device made it.
pub(crate) fn epoch_started(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (seq, at): (Seq, Timestamp),
    committer: &DeviceCertificate,
    own: Option<crate::OutboxId>,
    adds: &[DeviceId],
    removes: &[DeviceCertificate],
) -> Result<()> {
    crate::acknowledgment::members_changed(
        ctx.tx,
        space,
        seq,
        adds,
        removes.iter().map(|removed| removed.device),
    )?;
    crate::let_in::members_changed(ctx.tx, space, (committer.device, seq), adds, removes)?;
    let group = with_mls(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?))?;
    let mut open = admissions(ctx.tx, space)?;
    open.retain(|device, _| !removes.iter().any(|removed| removed.device == *device));
    for device in adds {
        crate::join_flow::came_in(ctx, space, *device)?;
        open.insert(
            *device,
            Admission {
                seq,
                epoch: group.epoch,
                committer: committer.device,
                source: committer.principal,
                asked: 0,
                asked_at: None,
            },
        );
    }
    crate::secret_standing::roster_changed(ctx, space, seq, &group.members, adds)?;
    let mut record = space::load(ctx.tx, space)?;
    // Every existing device observes the same sequenced Add. A replacement
    // leaf or a further device of either party never reopens a conversation.
    if record.paired_at.is_none()
        && let Some(peer) = space::direct_peer(&record, committer.principal)
        && group.members.iter().any(|member| member.principal == peer)
        && group
            .members
            .iter()
            .filter(|member| member.principal == peer)
            .all(|member| adds.contains(&member.device))
        && !removes.iter().any(|member| member.principal == peer)
    {
        record.paired_at = Some(at);
    }
    settle(
        &crate::join_link::holders(&record.policy, &group.members),
        &mut open,
    );
    put_admissions(ctx, space, &open)?;
    crate::governance::follow_roster(ctx, &mut record.policy, &group.members, removes, at)?;
    space::store(ctx.tx, &record)?;
    crate::bridge_approval::follow(ctx, space, &group.members, (seq, at))?;
    crate::permission::follow_roster(ctx, space, own, &group.members, removes)?;
    crate::space_management::drop_abandoned(ctx, space, &group.members)?;
    crate::space_management::drop_left(ctx.tx, space, &group.members, removes)?;
    crate::request_close::epoch(ctx.tx, space, at)?;
    let digest = capture(ctx, space)?.digest()?;
    let mut view = view(ctx.tx, space)?;
    view.starts.insert(group.epoch, digest);
    view.starts
        .retain(|epoch, _| epoch.saturating_add(EPOCHS) > group.epoch);
    ctx.tx.put(VIEW, space.as_bytes(), &view)?;
    crate::verification::epoch_started(ctx, space, group.epoch, &group.members)
}

fn handoff_key(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
) -> Result<(AeadKey, Vec<u8>)> {
    let context = rtk_codec::to_vec(&(commit, newcomer))?;
    let secret =
        with_mls(ctx, |p, v| {
            Ok(Group::from_space(space).export_secret(
                p,
                ExporterPurpose::StateHandoff,
                &context,
                v,
            )?)
        })?;
    let bytes: [u8; 32] = secret
        .as_bytes()
        .try_into()
        .map_err(|_| crate::store::corrupt("state handoff key"))?;
    Ok((AeadKey::from_bytes(Zeroizing::new(bytes)), context))
}

/// Projecting the Add and releasing it must count the same signers and evidence.
fn mandatory(
    ctx: &Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
    state: State,
    roster: &[DeviceCertificate],
) -> Result<Handoff> {
    let present: BTreeSet<PrincipalId> = roster.iter().map(|member| member.principal).collect();
    let mut departed = Vec::new();
    for principal in signers(ctx, &state)?.difference(&present) {
        departed.extend(crate::facts::load(ctx.tx, *principal)?);
    }
    let labels = Some(crate::label_state::snapshot(ctx, space, roster)?);
    #[cfg(feature = "test-support")]
    let labels = if ctx.tx.exists(space::LEGACY_LABELS, space.as_bytes())? {
        None
    } else {
        labels
    };
    let roots = crate::trust::rotations(ctx, roster)?;
    Ok(Handoff {
        space,
        commit,
        newcomer,
        state,
        departed,
        labels,
        roots,
        missed: gaps(ctx.tx, space)?.before(u64::MAX),
    })
}

/// Budget the signed statement's field names, Ed25519 signature, AEAD tag,
/// byte-string lengths and field framing.
const SEAL_OVERHEAD: usize = 256;

pub(crate) fn projected_size(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    admission: &space::AdmissionData,
) -> Result<usize> {
    let mut state = capture(ctx, space)?;
    let candidate = &admission.certificate.statement;
    if let Some(id) = admission.bridge {
        state
            .bridge_admissions
            .insert(candidate.device, crate::let_in::Binding::new(id));
    }
    let mut roster = space::roster(ctx, space)?;
    roster.retain(|member| member.device != candidate.device);
    roster.push(candidate.clone());
    crate::governance::arrived(
        &mut state.policy,
        candidate.principal,
        admission.redemption.as_ref(),
    );
    // The open admission can settle immediately. Count it until that is known.
    let commit = Seq(u64::MAX);
    state.admissions.insert(
        candidate.device,
        Admission {
            seq: commit,
            epoch: u64::MAX,
            committer: ctx.inner.device,
            source: ctx.principal()?,
            asked: 0,
            asked_at: None,
        },
    );
    let mut handoff = mandatory(ctx, space, commit, candidate.device, state, &roster)?;
    if let Some(labels) = &mut handoff.labels {
        labels.admissions.insert(
            candidate.device,
            crate::label_state::provenance(
                ctx,
                space,
                &handoff.state.policy,
                candidate,
                u64::MAX,
                space::admission_path(admission.join_intent.is_some()),
            )?,
        );
        if let Some(d) = &admission.egress {
            labels
                .declarations
                .retain(|(_, old)| old.statement.device != candidate.device);
            labels.declarations.push((commit, d.clone()));
        }
    }
    Ok(rtk_codec::to_vec(&handoff)?.len() + SEAL_OVERHEAD)
}

/// The committer of the Add at `commit`, once it is applied in full: the state sealed for
/// `newcomer`, which its Welcome carries.
pub(crate) fn handoff(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
) -> Result<Vec<u8>> {
    let state = capture(ctx, space)?;
    #[cfg(feature = "test-support")]
    let state = falsified(ctx, space, state)?;
    let roster = space::roster(ctx, space)?;
    let handoff = mandatory(ctx, space, commit, newcomer, state, &roster)?;
    let signed = Signed::sign(handoff, ctx.inner.keys().signing())?;
    // The key is used once: it is bound to this epoch, commit and newcomer.
    let (key, aad) = handoff_key(ctx, space, commit, newcomer)?;
    key.seal(&AeadNonce::ZERO, &aad, &rtk_codec::to_vec(&signed)?)
        .map_err(|_| crate::store::corrupt("state handoff seal"))
}

/// The principals whose signatures the documents in `state` carry.
fn signers(ctx: &Ctx<'_>, state: &State) -> Result<BTreeSet<PrincipalId>> {
    let policy = &state.policy;
    let mut signers: BTreeSet<_> = policy
        .roles
        .values()
        .map(|role| role.statement.editor)
        .chain(policy.grants.iter().map(|grant| grant.statement.issuer))
        .chain([policy.creator])
        .chain(crate::join_link::signers(policy))
        .collect();
    // Whoever waits to be readmitted is not in the group either.
    signers.extend(crate::facts::principal_of(
        ctx.tx,
        state.statement.statement.creator_device,
    )?);
    Ok(signers)
}

/// This device joined `space` through the Welcome of the Add at `commit`, committed by
/// `committer`: verify the state it was handed and install it. The space's record is stored
/// already, with the invitation's policy, which the handed one replaces.
pub(crate) fn accept(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    committer: (DeviceId, PrincipalId),
    committer_key: &VerifyingKey,
    sealed: &[u8],
) -> Result<Option<crate::LabelStateSnapshot>> {
    let me = ctx.inner.device;
    let (key, aad) = handoff_key(ctx, space, commit, me)?;
    let opened = key
        .open(&AeadNonce::ZERO, &aad, sealed)
        .map_err(|_| Outcome::HeaderMismatch)?;
    let signed: Signed<Handoff> = rtk_codec::from_slice(&opened)?;
    let handoff = signed
        .verify(committer_key)
        .map_err(|_| Outcome::HeaderMismatch)?;
    if handoff.space != space || handoff.commit != commit || handoff.newcomer != me {
        return Err(Outcome::HeaderMismatch.into());
    }
    let labels = handoff.labels.clone();
    let state = handoff.state.clone();
    crate::trust::follow(ctx, space, &handoff.roots)?;
    for facts in &handoff.departed {
        // What this device holds may end before the device or the key that signed. Facts that do not
        // extend it are older, and it keeps its own.
        let recorded =
            crate::facts::record_signer(ctx.tx, &ctx.inner.trust, ctx.now, facts.clone());
        match crate::receive::verdict(recorded)? {
            Ok(()) | Err(Outcome::PolicyInputStale) => {}
            Err(outcome) => return Err(outcome.into()),
        }
    }
    let group = with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?))?;
    check_admissions(&state, &group.members, me, commit, group.epoch, committer)?;
    crate::space_management::check_leaving(&state.leaving, &group.members)?;
    check_documents(ctx, space, &state)?;
    crate::reporting::verify_held(space, &state.policy, &group.members)?;
    crate::bridge_approval::check_held(&state.policy, &state.bridges, &group.members, commit)?;

    // Never let readmission roll an author back, or refresh an old
    // decision with the time of the Welcome.
    for (author, projection) in &state.derivatives {
        if (projection.space, projection.principal) != (space, *author)
            || projection.cg == 0
            || projection.published_at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        let key = rtk_codec::to_vec(&(space, *author))?;
        if let Some(old) = crate::derivation::projection(ctx.tx, space, *author)?
            && (old.cg > projection.cg || (old.cg == projection.cg && old != *projection))
        {
            return Err(Outcome::PolicyDenied.into());
        }
        ctx.tx.put(crate::derivation::CONSENT, &key, projection)?;
    }
    // Whatever this device kept from an earlier stay in the space is not the space's state now.
    crate::request_close::install(ctx.tx, space, &state.requests)?;
    crate::andon::replace(ctx.tx, space, &state.andons)?;
    crate::space_management::replace_pending(ctx.tx, space, &state.pending)?;
    for (name, audit) in &state.audits {
        if let Some(role) = state.policy.roles.get(name) {
            crate::governance::keep_audit(ctx.tx, &role.statement, audit)?;
        }
    }
    crate::space_management::replace_leaving(ctx.tx, space, &state.leaving)?;
    crate::bridge_approval::replace(ctx.tx, space, commit, &state.bridges)?;
    for (&device, &binding) in &state.bridge_admissions {
        if !group.members.iter().any(|member| member.device == device) {
            return Err(Outcome::HeaderMismatch.into());
        }
        crate::let_in::bind(ctx.tx, space, device, binding)?;
    }
    let revoked = state.policy.all_revoked();
    crate::governance::remember_revoked(ctx, revoked.map(|(id, until)| (id.clone(), *until)))?;
    let mut record = space::load(ctx.tx, space)?;
    record.paired_at = state.paired_at;
    record.policy = state.policy.clone();
    record.policy_statement = state.statement.clone();
    space::store(ctx.tx, &record)?;
    #[cfg(feature = "calls")]
    crate::calls::snapshot::install(ctx, space, state.calls.as_deref(), &group)?;
    ctx.tx.delete_prefix(ADMISSION, space.as_bytes())?;
    ctx.tx.delete(EVIDENCE, space.as_bytes())?;
    let mut gaps = Gaps::default();
    for seq in handoff.missed.named.iter().take(MISSED) {
        gaps.add(*seq, 0);
    }
    if handoff.missed.more {
        let agreed = false;
        gaps.rest = Some((commit, Gap { epoch: 0, agreed }));
    }
    ctx.tx.put(GAPS, space.as_bytes(), &gaps)?;
    crate::verification::joined(ctx.tx, space)?;
    put_admissions(ctx, space, &state.admissions)?;
    // What is held now is exactly what was handed over, so the digest to compare is its.
    let digest = state.digest()?;
    if capture(ctx, space)?.digest()? != digest {
        return Err(Outcome::HeaderMismatch.into());
    }
    if state.admissions.contains_key(&me) {
        ctx.tx.put(HANDOFF, space.as_bytes(), &signed)?;
    }
    ctx.tx.put(
        VIEW,
        space.as_bytes(),
        &View {
            starts: BTreeMap::from([(group.epoch, digest)]),
            anchored: None,
        },
    )?;
    crate::verification::epoch_started(ctx, space, group.epoch, &group.members)?;
    Ok(labels)
}

/// The handed open admissions are ones this newcomer could find: its own is the youngest, open
/// exactly when another holder is left to check it against, and names its committer. A committer
/// that misstates the others can only keep this one open longer.
fn check_admissions(
    state: &State,
    roster: &[DeviceCertificate],
    me: DeviceId,
    commit: Seq,
    epoch: u64,
    (committer, source): (DeviceId, PrincipalId),
) -> Result<()> {
    let own = Admission {
        seq: commit,
        epoch,
        committer,
        source,
        asked: 0,
        asked_at: None,
    };
    let others_older = state.admissions.iter().all(|(device, other)| {
        *device == me
            || (other.seq < commit
                && other.epoch < epoch
                && roster.iter().any(|member| member.device == *device))
    });
    let holders = crate::join_link::holders(&state.policy, roster);
    let expected = (!sole(&holders, &state.admissions, me, &own)).then_some(own);
    if !others_older || state.admissions.get(&me).copied() != expected {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}

/// Every document in a handed state, checked as a receiver on the live path checks it, except
/// for what only the log shows (that it was sequenced, and by an editor who held the right then),
/// which is what confirmation by a second holder is for.
fn check_documents(ctx: &Ctx<'_>, space: SpaceId, state: &State) -> Result<()> {
    let invited = space::load(ctx.tx, space)?.policy;
    let policy = &state.policy;
    if policy.creator != invited.creator
        || policy.kind != invited.kind
        || policy.capability_root != invited.capability_root
        || policy.generation < invited.generation
        || state.pending.len() > 1024
        || state
            .audits
            .keys()
            .any(|role| !policy.roles.contains_key(role))
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    space::verify_policy(ctx, space, policy, &state.statement)?;
    crate::transparent::check_agreement(policy, &space::load(ctx.tx, space)?.group)?;
    for (device, change) in &state.pending {
        crate::space_management::verify_pending(ctx, space, *device, change)?;
    }
    crate::governance::verify_held(ctx, space, policy)
}

/// A sequenced anchor from `device` of `sender`, judged by the one rule every receiver applies.
pub(crate) fn receive_anchor(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &crate::state_control::Author,
    bytes: &[u8],
) -> Result<()> {
    let anchor: Anchor = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    let current = with_mls(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?.epoch))?;
    if anchor.epoch > current || anchor.epoch.saturating_add(EPOCHS) <= current {
        return Err(Outcome::EpochStale.into());
    }
    #[cfg(feature = "test-support")]
    if ctx.tx.exists(FALSIFIED, space.as_bytes())? {
        return Ok(());
    }
    // A cut from before this device joined says nothing it can check; what the anchor confirms
    // for others still changes here as it does at every member.
    let own = view(ctx.tx, space)?.starts.get(&anchor.epoch).copied();
    let agrees = own.map(|own| own == anchor.digest);
    let mut gaps = gaps(ctx.tx, space)?;
    let complete = anchor.missed.is_empty();
    if agrees == Some(false) && complete {
        if gaps.before(anchor.epoch).is_empty() {
            return conflict(ctx, space, author.principal, anchor.epoch);
        }
        // This device misses a control and cannot say who is right. It stops, and states nothing
        // that would halt the others.
        return space::contradict_with(ctx, space, "missing-control");
    }
    let (device, sender) = (author.device, author.principal);
    let open = admissions(ctx.tx, space)?;
    if open.contains_key(&device) {
        // Only a holder whose own state is confirmed vouches for it.
        return Err(Outcome::PolicyInputStale.into());
    }
    if agrees == Some(true) {
        gaps.agree(anchor.epoch, &anchor.missed, sender != ctx.principal()?);
        ctx.tx.put(GAPS, space.as_bytes(), &gaps)?;
    }
    if !complete {
        // Members that hold one state decide alike whether this one agrees with it, and every member
        // knows the state the current epoch began with. An older cut is stated again.
        if anchor.epoch < current {
            return ctx.tx.put(DUE, space.as_bytes(), &());
        }
        if agrees != Some(true) {
            return Ok(());
        }
    }
    let left = open
        .iter()
        .filter(|(_, of)| of.epoch > anchor.epoch || sources(&open, of).contains(&sender))
        .map(|(device, of)| (*device, *of))
        .collect();
    put_admissions(ctx, space, &left)
}

/// Two signed statements about one cut disagree: this device's own digest (or the one its
/// committer signed) and the anchor just received, which stays in the history naming its signer.
/// The space is contradicted here (§7.7). A device whose own state is confirmed first states its
/// side, because a newcomer that was misled may have heard only the other.
fn conflict(ctx: &mut Ctx<'_>, space: SpaceId, signer: PrincipalId, epoch: u64) -> Result<()> {
    if space::load(ctx.tx, space)?.state != SpaceState::Active {
        return Ok(());
    }
    crate::contradiction::concerns(ctx, space, signer)?;
    if admission(ctx.tx, space, ctx.inner.device)?.is_some() {
        return space::contradict_with(ctx, space, "newcomer-state");
    }
    let id = queue_anchor(ctx, space, epoch)?;
    space::contradict_after(ctx, space, "newcomer-state", id)?;
    ctx.tx.put(EVIDENCE, space.as_bytes(), &id)
}

/// The one message this device still owes a space it holds as contradicted: its own signed
/// digest of the cut the conflict is about.
pub(crate) fn evidence(tx: &Tx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    tx.get(EVIDENCE, space.as_bytes())
}

/// After the evidence of a contradiction left, or cannot, the group stops for good.
pub(crate) fn evidence_settled(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if let Some(id) = evidence(ctx.tx, space)?
        && !is_open(ctx.tx, id)?
    {
        ctx.tx.delete(EVIDENCE, space.as_bytes())?;
        space::contradict(ctx, space)?;
    }
    Ok(())
}

fn is_open(tx: &Tx<'_>, id: OutboxId) -> Result<bool> {
    Ok(outbox::load(tx, id)?.is_some_and(|entry| {
        matches!(
            entry.state,
            EntryState::Queued | EntryState::Prepared { .. }
        )
    }))
}

/// A sequenced request for an anchor from `device`.
pub(crate) fn receive_request(ctx: &mut Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    let at = ctx.now;
    let Some(mut of) = admission(ctx.tx, space, device)? else {
        // Its own admission is settled, and it asks whether it misses a control. That is between
        // it and whoever answers: nothing members agree on depends on it.
        return answer_gap(ctx, space, device);
    };
    if of
        .asked_at
        .is_some_and(|last| at < last.saturating_add(REQUEST_GAP))
    {
        return Err(Outcome::Overloaded.into());
    }
    of.asked = of.asked.saturating_add(1);
    of.asked_at = Some(at);
    ctx.tx.put(ADMISSION, &key(space, device), &of)?;
    ctx.tx.put(DUE, space.as_bytes(), &())
}

/// Anchor the latest cut for `device`, which may miss a control, if this device is among those
/// that answer it and has not anchored that cut yet. One that misses controls itself answers too.
fn answer_gap(ctx: &mut Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    let view = view(ctx.tx, space)?;
    let Some((&latest, _)) = view.starts.last_key_value() else {
        return Ok(());
    };
    if device == ctx.inner.device
        || view.anchored.is_some_and(|(_, epoch)| epoch >= latest)
        || admission(ctx.tx, space, ctx.inner.device)?.is_some()
        || !space::load(ctx.tx, space)?.is_operational()
    {
        return Ok(());
    }
    let open = admissions(ctx.tx, space)?;
    let roster = space::roster(ctx, space)?;
    let Some(asker) = roster.iter().find(|member| member.device == device) else {
        return Ok(());
    };
    let (me, asker) = (ctx.principal()?, asker.principal);
    let rank = |principal: PrincipalId| {
        rtk_proto::tagged_digest(
            "ratatoskr.sdk.state-answering",
            &(space, latest, asker, principal),
        )
    };
    let own = rank(me)?;
    let mut before = 0;
    for other in roster
        .iter()
        .filter(|member| !open.contains_key(&member.device))
        .map(|member| member.principal)
        .collect::<BTreeSet<_>>()
    {
        if other != asker && other != me && rank(other)? < own {
            before += 1;
        }
    }
    if me != asker && before < ANSWERING {
        queue_anchor(ctx, space, latest)?;
    }
    Ok(())
}

/// After an item of `space` was applied: queue the anchor this device owes an open admission.
pub(crate) fn after_item(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    evidence_settled(ctx, space)?;
    if !ctx.tx.exists(DUE, space.as_bytes())? {
        return Ok(());
    }
    ctx.tx.delete(DUE, space.as_bytes())?;
    let open = admissions(ctx.tx, space)?;
    let me = ctx.inner.device;
    if open.is_empty()
        || open.contains_key(&me)
        || space::find(ctx.tx, space)?.is_none_or(|record| !record.is_operational())
    {
        return Ok(());
    }
    // One device answers for a principal: the lowest of those whose own state is confirmed.
    let mut holders: BTreeMap<PrincipalId, DeviceId> = BTreeMap::new();
    let policy = space::load(ctx.tx, space)?.policy;
    for member in crate::join_link::holders(&policy, &space::roster(ctx, space)?) {
        if !open.contains_key(&member.device) {
            holders
                .entry(member.principal)
                .and_modify(|device| *device = (*device).min(member.device))
                .or_insert(member.device);
        }
    }
    let principal = ctx.principal()?;
    if holders.get(&principal) != Some(&me) {
        return Ok(());
    }
    let view = view(ctx.tx, space)?;
    let on_its_way = match view.anchored {
        Some((id, epoch)) => is_open(ctx.tx, id)?.then_some(epoch),
        None => None,
    };
    let mut owed = false;
    for of in open.values() {
        owed |= on_its_way.is_none_or(|epoch| epoch < of.epoch)
            && answers(space, of, principal, holders.keys(), &sources(&open, of))?;
    }
    // The latest cut serves every open admission at once.
    if owed && let Some((epoch, _)) = view.starts.last_key_value() {
        queue_anchor(ctx, space, *epoch)?;
    }
    Ok(())
}

/// Whether `principal` is among those that answer an admission, by a digest every member ranks
/// alike.
fn answers<'a>(
    space: SpaceId,
    of: &Admission,
    principal: PrincipalId,
    holders: impl Iterator<Item = &'a PrincipalId>,
    sources: &BTreeSet<PrincipalId>,
) -> Result<bool> {
    let rank = |holder: &PrincipalId| -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.state-answering",
            &(space, of.seq, holder),
        )?)
    };
    if sources.contains(&principal) {
        return Ok(false);
    }
    let own = rank(&principal)?;
    let circle = ANSWERING.saturating_mul(4usize.saturating_pow(of.asked));
    let mut before = 0usize;
    for holder in holders.filter(|holder| !sources.contains(holder)) {
        if rank(holder)? < own {
            before += 1;
        }
    }
    Ok(before < circle)
}

fn queue_control(ctx: &mut Ctx<'_>, space: SpaceId, name: &str, body: Vec<u8>) -> Result<OutboxId> {
    let thread = space::load(ctx.tx, space)?.main_thread;
    outbox::queue(
        ctx,
        Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: name.into(),
                body,
            }),
        ),
    )
}

fn queue_anchor(ctx: &mut Ctx<'_>, space: SpaceId, epoch: u64) -> Result<OutboxId> {
    let mut view = view(ctx.tx, space)?;
    let digest = *view
        .starts
        .get(&epoch)
        .ok_or_else(|| crate::store::missing("epoch-start digest"))?;
    let missed = gaps(ctx.tx, space)?.before(epoch);
    let body = rtk_codec::to_vec(&Anchor {
        epoch,
        digest,
        missed,
    })?;
    let id = queue_control(ctx, space, ANCHOR_CONTROL, body)?;
    view.anchored = Some((id, epoch));
    ctx.tx.put(VIEW, space.as_bytes(), &view)?;
    Ok(id)
}

/// Where a test makes this device lie: what it hands newcomers instead of the state it holds.
#[cfg(feature = "test-support")]
const FALSIFIED: &str = "newcomer-falsified";
/// What a lying committer changes in the state it hands over.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FalseState {
    /// Role versions put in place of the held ones.
    pub roles: BTreeMap<String, Signed<crate::RoleEdit>>,
    /// A speaking policy put in place of the held one.
    #[cfg(feature = "calls")]
    pub speaking: Option<crate::calls::SpeakingPolicy>,
}
#[cfg(feature = "test-support")]
fn falsified(ctx: &Ctx<'_>, space: SpaceId, mut state: State) -> Result<State> {
    let Some(lie) = ctx.tx.get::<FalseState>(FALSIFIED, space.as_bytes())? else {
        return Ok(state);
    };
    for (name, role) in lie.roles {
        state.audits.remove(&name);
        state.policy.roles.insert(name, role);
    }
    #[cfg(feature = "calls")]
    if let Some(policy) = lie.speaking {
        state.calls = crate::calls::snapshot::falsified(state.calls.as_deref(), policy)?;
    }
    Ok(state)
}
#[cfg(feature = "test-support")]
impl Endpoint {
    /// Test support: from now on hand newcomers of `space` a false state, and judge no anchor
    /// there, as a modified client would.
    pub async fn falsify_state(&self, space: SpaceId, lie: FalseState) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(FALSIFIED, space.as_bytes(), &lie))
            .await
    }
    /// Test support: why this device holds `space` as contradicted, latest last.
    pub async fn contradictions(&self, space: SpaceId) -> Result<Vec<String>> {
        self.run(move |ctx| {
            let noted = ctx
                .tx
                .scan::<String>(crate::store::kind::CONTRADICTION, space.as_bytes())?;
            Ok(noted.into_iter().map(|(_, reason)| reason).collect())
        })
        .await
    }
    /// Test support: the encoded anchor of the current epoch over the false state, for a liar
    /// that keeps to its story.
    pub async fn false_anchor(&self, space: SpaceId) -> Result<Vec<u8>> {
        self.run(move |ctx| {
            let epoch = with_mls(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?.epoch))?;
            let state = capture(ctx, space)?;
            let digest = falsified(ctx, space, state)?.digest()?;
            Ok(rtk_codec::to_vec(&Anchor {
                epoch,
                digest,
                missed: Missed::default(),
            })?)
        })
        .await
    }
}

impl Endpoint {
    /// How sure this device is that it holds the authority and call state of `space` as the
    /// members do (§7.7): `Unchecked` from its admission until a holder other than its committer
    /// confirmed the state it was handed. Work continues meanwhile.
    pub async fn state_confirmation(&self, space: SpaceId) -> Result<StateConfirmation> {
        self.run(move |ctx| {
            space::load(ctx.tx, space)?;
            confirmation(ctx, space)
        })
        .await
    }

    /// Ask the holders to confirm this device's state wherever that is outstanding for longer
    /// than an answer normally takes. A driver calls this periodically; each request reaches
    /// more of the members. Returns the queued requests.
    pub async fn request_state_confirmations(&self) -> Result<Vec<OutboxId>> {
        self.run_changed(|ctx| {
            let mut queued = Vec::new();
            for record in space::all(ctx.tx)? {
                let mut gaps = gaps(ctx.tx, record.space)?;
                let latest = view(ctx.tx, record.space)?
                    .starts
                    .last_key_value()
                    .map(|(epoch, _)| *epoch);
                let since = if let Some(of) = admission(ctx.tx, record.space, ctx.inner.device)? {
                    of.asked_at.unwrap_or(record.opened_at)
                } else if latest
                    .is_some_and(|latest| gaps.open().is_some_and(|(_, gap)| gap.epoch < latest))
                    && record.is_operational()
                    && gaps
                        .asked_at
                        .is_none_or(|asked| ctx.now >= asked.saturating_add(patience(gaps.asked)))
                {
                    gaps.asked = gaps.asked.saturating_add(1);
                    gaps.asked_at = Some(ctx.now);
                    ctx.tx.put(GAPS, record.space.as_bytes(), &gaps)?;
                    Timestamp::from_millis(0)
                } else {
                    continue;
                };
                if record.is_operational() && ctx.now >= since.saturating_add(PATIENCE) {
                    let body = rtk_codec::to_vec(&())?;
                    queued.push(queue_control(ctx, record.space, REQUEST_CONTROL, body)?);
                }
            }
            Ok(queued)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(n: u8) -> DeviceId {
        DeviceId::from_bytes([n; 16])
    }
    fn principal(n: u8) -> PrincipalId {
        PrincipalId::from_bytes([n; 16])
    }
    /// A roster in which device `n` belongs to principal `p`.
    fn roster(members: &[(u8, u8)]) -> Vec<DeviceCertificate> {
        members
            .iter()
            .map(|(n, p)| DeviceCertificate {
                device: device(*n),
                principal: principal(*p),
                ..certificate()
            })
            .collect()
    }
    fn certificate() -> DeviceCertificate {
        use rtk_crypto::{SeededRng, SigningKey};
        let key = SigningKey::generate(&mut SeededRng::from_u64(1), KeyClass::Device);
        DeviceCertificate {
            principal: principal(0),
            device: device(0),
            device_key: key.verifying_key(),
            client_class: rtk_types::ClientClass::Native,
            key_custody: rtk_types::KeyCustody::PrincipalHeld,
            admitted_by: rtk_proto::Admitter::Device(device(0)),
            issued_at: Timestamp::from_millis(0),
        }
    }
    fn added(seq: u64, committer: u8, source: u8) -> Admission {
        Admission {
            seq: Seq(seq),
            epoch: seq,
            committer: device(committer),
            source: principal(source),
            asked: 0,
            asked_at: None,
        }
    }

    /// With the committer the only holder there is nothing to check against; with any other
    /// confirmed holder there is, however the two newcomers were admitted.
    #[test]
    fn an_admission_settles_only_when_no_other_holder_is_left() {
        let mut open = BTreeMap::from([(device(3), added(5, 1, 1))]);
        settle(&roster(&[(1, 1), (3, 3)]), &mut open);
        assert!(open.is_empty(), "a sole holder defines the state");

        let mut open = BTreeMap::from([(device(3), added(5, 1, 1)), (device(4), added(6, 3, 3))]);
        settle(&roster(&[(1, 1), (2, 2), (3, 3), (4, 4)]), &mut open);
        assert_eq!(open.len(), 2, "B holds the state too");

        // B leaves: C rests on A alone. D, whom C admitted, can now be checked against A.
        settle(&roster(&[(1, 1), (3, 3), (4, 4)]), &mut open);
        assert_eq!(open.keys().copied().collect::<Vec<_>>(), [device(4)]);
        assert_eq!(
            sources(&open, &open[&device(4)]),
            BTreeSet::from([principal(3)])
        );
    }

    /// The same word never counts twice: whoever stands behind an unconfirmed committer is a
    /// source of the state it hands on.
    #[test]
    fn the_sources_of_an_admission_include_those_behind_its_committer() {
        let open = BTreeMap::from([(device(3), added(5, 1, 1)), (device(4), added(6, 3, 3))]);
        assert_eq!(
            sources(&open, &open[&device(4)]),
            BTreeSet::from([principal(1), principal(3)])
        );
        // A forged cycle ends.
        let cycle = BTreeMap::from([(device(3), added(5, 4, 4)), (device(4), added(6, 3, 3))]);
        assert_eq!(sources(&cycle, &cycle[&device(3)]).len(), 2);
    }
}
