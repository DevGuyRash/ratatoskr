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
//! * **What nobody told the newcomer.** A holder names what it went on without ([`crate::missed`]).
//!   Two that lack the same hold one state, so a difference between them is conflicting evidence
//!   too. If one names a control that the committer did not mention, its agreement may only mean that
//!   both lack it: the newcomer keeps that to itself as a doubt, holds its agents, and goes on asking
//!   until a holder that has read it agrees.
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
use crate::endpoint::{Ctx, with_mls_read, with_space_mls};
use crate::missed;
use crate::outbox::{self, EntryState};
use crate::space::{self, PolicyStatement, SpacePolicy, SpaceRecord, SpaceState};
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
/// What the state this device was handed may lack without its committer having said so, by space.
const DOUBT: &str = "newcomer-doubt";
/// How a device whose admission is settled asked this one for an anchor, and which of them wait for
/// one, by `space ‖ device`.
const ASKERS: &str = "newcomer-askers";
const WAITING: &str = "newcomer-waiting";
/// The anchor that states this device's side of a contradiction, by space.
const EVIDENCE: &str = "newcomer-evidence";

/// How many epoch starts a device keeps: an anchor may name any of them.
const EPOCHS: u64 = 64;
/// How many principals answer an admission without being asked. Each request widens the circle
/// fourfold, so absent holders are passed over without every member answering every admission.
const ANSWERING: usize = 3;
/// How many anchors a device sends within an hour because of the doubts of one other.
const ANSWERS: u32 = 3;
/// The least sequenced time between two requests of one device that count.
const REQUEST_GAP: DurationMs = DurationMs::from_mins(1);
/// How long a device waits for an unasked anchor, and between its requests.
const PATIENCE: DurationMs = DurationMs::from_mins(5);
/// What a receiver accepts of an anchor or a request.
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    // In addition to each sequence, the handoff can now identify its
    // device. Allow both maps and the digest, still bounded to NAMED entries.
    max_size: 16 * 1024,
    max_depth: 6,
    max_seq_len: missed::NAMED,
};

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

/// This device's own check of what it was handed, from its admission until it is settled. No digest
/// covers it: which admissions are open is the same for all, whatever this one was told.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Doubt {
    of: Admission,
    /// What the committer said that its state lacks.
    told: missed::Missed,
    /// Whether this device was in the space before.
    returned: bool,
    /// Whether a holder agreed, whatever it said that it lacks.
    agreed: bool,
    /// The controls that may be missing here though the committer did not say so.
    untold: BTreeSet<Seq>,
    /// How often this device asked about them, and when it last did.
    asked: u32,
    asked_at: Option<Timestamp>,
}
impl Doubt {
    /// A holder that lacks `missed` holds the same state as this device, or another.
    fn hears(&mut self, missed: &missed::Missed, agrees: bool) {
        let mut untold = missed.beyond(&self.told, self.of.seq);
        // One that names only the oldest rules out nothing, unless the committer said as much.
        if agrees && (!missed.has_more() || self.told.has_more()) {
            // It read whatever it does not name, and that made no difference.
            if self.agreed {
                untold.retain(|seq| self.untold.contains(seq));
            }
            (self.agreed, self.untold) = (true, untold);
        } else if !self.agreed {
            // A difference that neither can explain by what it lacks itself. A device that returned
            // is let in again for what its committer named.
            if !agrees && !self.returned {
                untold.extend(self.told.beyond(missed, self.of.seq));
            }
            self.untold.extend(untold);
        }
    }
    fn is_settled(&self) -> bool {
        self.agreed && self.untold.is_empty()
    }
}

/// The state every member derives from the log, in full. Its digest at an epoch's start is what
/// an anchor names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    register_history: crate::coordination::HistoryRules,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    archive_periods: crate::space_archive::Periods,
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
    derivatives: BTreeMap<PrincipalId, crate::derivation::Proof>,
    /// The highest refused generation of everybody who published no decision that counts.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    derivative_floors: BTreeMap<PrincipalId, u64>,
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
    /// Only a commitment stays in the signed evidence after the welcome is opened.
    notice_digest: [u8; 32],
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
    state: State,
    /// Retained positions depend on local erasure, so they travel under the
    /// committer's signature but do not decide the authority-state digest.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    registers: crate::ops::RegisterSnapshot,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    register_ends: crate::ops::RegisterEnds,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unseen_bases: BTreeSet<Seq>,
    /// The identity facts of principals who signed a document in the state and left since: the
    /// newcomer could not check their signatures without them. Each authenticates itself.
    departed: Vec<PrincipalFacts>,
    /// Label inputs at admission, including the newcomer's own sequenced declaration.
    /// Older personal invitations carried only an invitation-time snapshot.
    labels: Option<crate::LabelStateSnapshot>,
    /// How the roots of its members' orgs came to be the ones they are: a newcomer may have been
    /// installed before. Each authenticates itself.
    roots: Vec<crate::trust::OrgRootStatement>,
    /// The controls the committer went on without: whatever they changed is missing in the state.
    missed: missed::Missed,
    /// The first of them that may have been a stop, or have taken a right from somebody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hole: Option<Seq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restrictions: Option<missed::Page>,
    /// How many notices in force could not be handed over with it (§14.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notices_left_out: Option<crate::ops::LeftOut>,
    /// What threads have in place of the space's defaults (§8.2), without their titles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    threads: Vec<crate::space_management::ThreadRules>,
    /// For a device that agreed to go on from a lost server: what came late of the restrictions
    /// from before the move (§18.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    late: Vec<crate::succession::late::Handed>,
}
impl rtk_proto::Statement for Handoff {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.state-handoff", KeyClass::Device)
    }
}

/// The body of an anchor: the digest of the state at the start of `epoch`, and the controls
/// before it that its sender went on without, if there are any ([`missed::stated`]).
#[derive(Serialize, Deserialize)]
struct Anchor {
    epoch: u64,
    digest: [u8; 32],
    missed: missed::Missed,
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
    /// has confirmed that state yet, or only holders that lack a control which `source` did not
    /// mention. With this device's own principal as the source: it never read a
    /// control at `since` that may have taken something away.
    Unchecked { source: PrincipalId, since: Seq },
}

fn key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

fn admission(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<Option<Admission>> {
    tx.get(ADMISSION, &key(space, device))
}

/// The open admissions of `space`, by the place of the device ([`crate::chain::slot`]).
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

fn doubt(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Doubt>> {
    tx.get(DOUBT, space.as_bytes())
}
/// The admission of this device, until it is settled for this device too.
fn unconfirmed(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Admission>> {
    Ok(
        match admission(ctx.tx, space, crate::chain::own_slot(ctx, space)?)? {
            Some(open) => Some(open),
            None => doubt(ctx.tx, space)?.map(|doubt| doubt.of),
        },
    )
}
/// Whether members lack a control of `space` that whoever let this device in did not mention: it may
/// have been a stop, and that member may have kept it to itself.
pub(crate) fn doubted(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let Some(doubt) = doubt(ctx.tx, space)? else {
        return Ok(false);
    };
    Ok(!doubt.untold.is_empty()
        || admission(ctx.tx, space, crate::chain::own_slot(ctx, space)?)?.is_none())
}

/// How sure this device is of its state in `space`.
pub(crate) fn confirmation(ctx: &Ctx<'_>, space: SpaceId) -> Result<StateConfirmation> {
    Ok(match unconfirmed(ctx, space)? {
        Some(open) => StateConfirmation::Unchecked {
            source: open.source,
            since: open.seq,
        },
        None => match missed::hole(ctx.tx, space)? {
            Some(since) => StateConfirmation::Unchecked {
                source: ctx.principal()?,
                since,
            },
            None => StateConfirmation::Confirmed,
        },
    })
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
        register_history: crate::coordination::histories(ctx.tx, space)?,
        archive_periods: crate::space_archive::periods(ctx.tx, space)?,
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
        derivatives: crate::derivation::projections(ctx, space)?,
        derivative_floors: crate::derivation::floors(ctx, space)?,
        bridge_admissions: crate::let_in::bindings(ctx.tx, space)?,
        bridges: crate::bridge_approval::held(ctx.tx, space)?,
        statement: record.policy_statement,
        policy: record.policy,
    })
}

/// The state of a space at one position, to go back to when a control that was missing there turns up
/// ([`crate::missed`]).
#[derive(Serialize, Deserialize)]
pub(crate) struct Cut {
    state: State,
    /// Written only where there is one: a build with calls reads what one without them kept.
    #[cfg(feature = "calls")]
    #[serde(default, skip_serializing_if = "no_call")]
    call: crate::calls::Kept,
}
#[cfg(feature = "calls")]
fn no_call(call: &crate::calls::Kept) -> bool {
    matches!(call, (None, None))
}
/// The state of `space` as it is now.
pub(crate) fn cut(ctx: &Ctx<'_>, space: SpaceId) -> Result<Cut> {
    let mut state = capture(ctx, space)?;
    state.requests = crate::request_close::all(ctx.tx, space)?;
    Ok(Cut {
        state,
        #[cfg(feature = "calls")]
        call: crate::calls::kept(ctx.tx, space)?,
    })
}
/// Go back to `cut`. The admissions stay as they are: only commits, anchors and requests change them,
/// and those are not judged again.
pub(crate) fn restore(ctx: &mut Ctx<'_>, space: SpaceId, cut: &Cut) -> Result<()> {
    install(ctx, space, &cut.state)?;
    crate::request_close::restore(ctx.tx, space, &cut.state.requests)?;
    crate::bridge_approval::restore(ctx.tx, space, &cut.state.bridges)?;
    crate::let_in::restore(ctx.tx, space, &cut.state.bridge_admissions)?;
    crate::derivation::restore(ctx, space, &cut.state.derivatives)?;
    crate::derivation::restore_floors(ctx, space, &cut.state.derivative_floors)?;
    #[cfg(feature = "calls")]
    crate::calls::restore(ctx.tx, space, &cut.call)?;
    Ok(())
}
/// Hold `state` from now on, but for its bridges, its call and its admissions.
fn install(ctx: &mut Ctx<'_>, space: SpaceId, state: &State) -> Result<()> {
    crate::coordination::replace_histories(ctx.tx, space, &state.register_history)?;
    crate::space_archive::install(ctx.tx, space, &state.archive_periods)?;
    crate::andon::replace(ctx.tx, space, &state.andons)?;
    crate::space_management::replace_pending(ctx.tx, space, &state.pending)?;
    for (name, audit) in &state.audits {
        if let Some(role) = state.policy.roles.get(name) {
            crate::governance::keep_audit(ctx.tx, &role.statement, audit)?;
        }
    }
    crate::space_management::replace_leaving(ctx.tx, space, &state.leaving)?;
    let mut record = space::load(ctx.tx, space)?;
    record.paired_at = state.paired_at;
    record.policy = state.policy.clone();
    record.policy_statement = state.statement.clone();
    space::store(ctx.tx, &record)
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
    let me = crate::chain::own_slot(ctx, space)?;
    for (device, _) in admissions(ctx.tx, space)? {
        if open.contains_key(&device) {
            continue;
        }
        ctx.tx.delete(ADMISSION, &key(space, device))?;
        if device == me {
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
/// `adds`, which names places, and `removes`. `own` is the commit's entry if this device made it.
pub(crate) fn epoch_started(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (seq, at): (Seq, Timestamp),
    committer: &DeviceCertificate,
    own: Option<crate::OutboxId>,
    adds: &[DeviceId],
    removes: &[DeviceCertificate],
) -> Result<()> {
    if !ctx.tx.exists(
        crate::space_management::RENEWAL,
        &crate::store::seq_key(space, seq),
    )? {
        missed::epoch_started(ctx.tx, space)?;
    }
    if !adds.is_empty() && own.is_none() {
        missed::Page::snapshot(ctx.tx, space)?.reference(ctx.tx, space)?;
    }
    let group = crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Ok(Group::from_space(space).info(p, v)?)
    })?;
    let here = crate::chain::placed(ctx.tx, space, &group.members)?;
    let gone = crate::chain::placed(ctx.tx, space, removes)?;
    let by = crate::chain::slot_of(ctx.tx, space, committer)?;
    crate::let_in::members_changed(ctx.tx, space, (by, seq, ctx.now), adds, &gone, &here)?;
    crate::org_handles::members_changed(ctx, space, at, adds, &gone, &here)?;
    crate::succession::consume(ctx.tx, space, &group.members)?;
    let mut open = admissions(ctx.tx, space)?;
    open.retain(|device, _| !gone.iter().any(|removed| removed.device == *device));
    for device in adds {
        let Some(member) = here.iter().position(|m| m.device == *device) else {
            continue;
        };
        let member = &group.members[member];
        if !gone.iter().any(|old| old.device == *device) {
            crate::contact::observed(ctx, space, seq, at, member, own.is_some())?;
        }
        crate::join_flow::came_in(ctx, space, member)?;
        open.insert(
            *device,
            Admission {
                seq,
                epoch: group.epoch,
                committer: by,
                source: committer.principal,
                asked: 0,
                asked_at: None,
            },
        );
    }
    crate::secret_standing::roster_changed(ctx, space, seq, &here, adds)?;
    let mut record = space::load(ctx.tx, space)?;
    // Every existing device observes the same sequenced Add. A replacement
    // leaf or a further device of either party never reopens a conversation.
    if record.paired_at.is_none()
        && let Some(peer) = space::direct_peer(&record, committer.principal)
        && group.members.iter().any(|member| member.principal == peer)
        && here
            .iter()
            .filter(|member| member.principal == peer)
            .all(|member| adds.contains(&member.device))
        && !removes.iter().any(|member| member.principal == peer)
    {
        record.paired_at = Some(at);
    }
    let holders = crate::join_link::holders(&record.policy, &here);
    settle(&holders, &mut open);
    put_admissions(ctx, space, &open)?;
    if !adds.is_empty() {
        let committer = (committer.principal, committer.device);
        crate::succession::late::members_came(ctx, space, committer)?;
    }
    if let Some(doubt) = doubt(ctx.tx, space)?
        && sole(
            &holders,
            &open,
            crate::chain::own_slot(ctx, space)?,
            &doubt.of,
        )
    {
        ctx.tx.delete(DOUBT, space.as_bytes())?;
    }
    space::store(ctx.tx, &record)?;
    follow_epoch(
        ctx,
        space,
        (seq, at),
        own,
        &group.members,
        removes,
        group.epoch,
    )?;
    crate::verification::epoch_started(ctx, space, group.epoch, &group.members)
}

/// Replay only the state consequences of a verified self-update. Its roster and
/// policy did not change. The MLS ratchet and verification history stay ahead.
pub(crate) fn renewed_again(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    at: Timestamp,
    epoch: u64,
) -> Result<()> {
    let roster = space::roster(ctx, space)?;
    #[cfg(feature = "calls")]
    crate::calls::commit_applied(ctx, space, epoch, at, &[], &[])?;
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Control,
        "replaying space state across a key refresh",
        space,
        seq,
        epoch
    );
    follow_epoch(ctx, space, (seq, at), None, &roster, &[], epoch)
}

fn follow_epoch(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (seq, at): (Seq, Timestamp),
    own: Option<crate::OutboxId>,
    roster: &[DeviceCertificate],
    removes: &[DeviceCertificate],
    epoch: u64,
) -> Result<()> {
    let mut record = space::load(ctx.tx, space)?;
    crate::governance::follow_roster(&mut record.policy, roster, removes, at);
    space::store(ctx.tx, &record)?;
    crate::bridge_approval::follow(ctx, space, roster, (seq, at))?;
    crate::permission::follow_roster(ctx, space, own, roster, removes, at)?;
    crate::space_management::drop_abandoned(ctx, space, roster)?;
    crate::space_management::drop_left(ctx.tx, space, roster, removes)?;
    crate::request_close::epoch(ctx.tx, space, at)?;
    let digest = capture(ctx, space)?.digest()?;
    let mut view = view(ctx.tx, space)?;
    view.starts.insert(epoch, digest);
    view.starts
        .retain(|start, _| start.saturating_add(EPOCHS) > epoch);
    ctx.tx.put(VIEW, space.as_bytes(), &view)
}

fn handoff_key(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
) -> Result<(AeadKey, Vec<u8>)> {
    let context = rtk_codec::to_vec(&(commit, newcomer))?;
    let secret =
        with_space_mls(ctx, space, |p, v| {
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
) -> Result<(Handoff, Vec<crate::ops::StandingNotice>)> {
    let place = crate::chain::placed(ctx.tx, space, roster)?
        .iter()
        .position(|member| member.device == newcomer)
        .ok_or(Outcome::NotAdmitted)?;
    let to = roster[place].principal;
    let (notices, notices_left_out) = crate::ops::standing_notices(ctx, space, to)?;
    let present: BTreeSet<PrincipalId> = roster.iter().map(|member| member.principal).collect();
    let mut departed = Vec::new();
    let mut authors = signers(ctx, &state)?;
    authors.extend(notices.iter().map(|notice| notice.author));
    for principal in authors.difference(&present) {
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
    let (registers, register_ends, unseen_bases) = crate::ops::register_snapshot(ctx, space)?;
    Ok((
        Handoff {
            registers,
            register_ends,
            unseen_bases,
            notice_digest: rtk_proto::tagged_digest("ratatoskr.sdk.standing-notices", &notices)?,
            space,
            commit,
            newcomer,
            state,
            departed,
            labels,
            roots,
            notices_left_out,
            threads: crate::space_management::thread_rules(ctx.tx, space)?,
            late: crate::succession::late::handed(ctx, space, &roster[place])?,
            restrictions: None,
            missed: missed::stated(ctx.tx, space, u64::MAX)?,
            hole: missed::hole(ctx.tx, space)?,
        },
        notices,
    ))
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
    let slot = crate::chain::slot_of(ctx.tx, space, candidate)?;
    if let Some(binding) = crate::let_in::Binding::at_add(ctx.tx, space, slot, admission.bridge)? {
        state.bridge_admissions.entry(slot).or_insert(binding);
    }
    let mut roster = space::roster(ctx, space)?;
    roster.retain(|member| {
        (member.principal, member.device) != (candidate.principal, candidate.device)
    });
    roster.push(candidate.clone());
    crate::governance::arrived(
        &mut state.policy,
        candidate.principal,
        admission.redemption.as_ref(),
    );
    // The open admission can settle immediately. Count it until that is known.
    let commit = Seq(u64::MAX);
    state.admissions.insert(
        slot,
        Admission {
            seq: commit,
            epoch: u64::MAX,
            committer: crate::chain::own_slot(ctx, space)?,
            source: ctx.principal()?,
            asked: 0,
            asked_at: None,
        },
    );
    let (mut handoff, notices) = mandatory(ctx, space, commit, slot, state, &roster)?;
    if let Some(labels) = &mut handoff.labels {
        labels.admissions.insert(
            slot,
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
    Ok(rtk_codec::to_vec(&(handoff, notices))?.len() + SEAL_OVERHEAD + 128)
}

/// The committer of the Add at `commit`, once it is applied in full: the state sealed for
/// `newcomer`, which its Welcome carries.
pub(crate) fn handoff(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
    room: usize,
) -> Result<Vec<u8>> {
    let state = capture(ctx, space)?;
    #[cfg(feature = "test-support")]
    let state = falsified(ctx, space, state)?;
    let roster = space::roster(ctx, space)?;
    let (handoff, notices) = mandatory(ctx, space, commit, newcomer, state, &roster)?;
    #[cfg(feature = "test-support")]
    let handoff = match ctx.tx.get::<FalseState>(FALSIFIED, space.as_bytes())? {
        Some(FalseState {
            gaps: Some(gaps), ..
        }) => Handoff {
            missed: missed::Missed::naming(gaps),
            hole: None,
            ..handoff
        },
        _ => handoff,
    };
    let mut handoff = handoff;
    let page = missed::Page::snapshot(ctx.tx, space)?;
    if page != missed::Page::default() {
        let size =
            rtk_codec::to_vec(&(&handoff, &notices))?.len() + rtk_codec::to_vec(&page)?.len();
        handoff.restrictions = Some(if size + SEAL_OVERHEAD + 128 <= room {
            page
        } else {
            page.reference(ctx.tx, space)?
        });
    }
    let signed = Signed::sign(handoff, ctx.inner.keys().signing())?;
    // The key is used once: it is bound to this epoch, commit and newcomer.
    let (key, aad) = handoff_key(ctx, space, commit, newcomer)?;
    key.seal(
        &AeadNonce::ZERO,
        &aad,
        &rtk_codec::to_vec(&(signed, notices))?,
    )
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
    signers.extend(crate::facts::signed_by(
        ctx.tx,
        state.statement.statement.creator_device,
        &state.statement,
    )?);
    Ok(signers)
}

/// This device joined `space` through the Welcome of the Add at `commit`, committed by
/// `committer`: verify the state it was handed and install it. The space's record is stored
/// already, with the invitation's policy, which the handed one replaces. A device that returns
/// because it missed a control brings what it `held` there: the state may not go back behind that.
pub(crate) fn accept(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    committer: (DeviceId, PrincipalId),
    committer_key: &VerifyingKey,
    (sealed, heads): (&[u8], &[rtk_proto::ChainHead]),
    (held, confirmed_return): (Option<&SpaceRecord>, bool),
) -> Result<Option<crate::LabelStateSnapshot>> {
    let me = crate::chain::own_slot(ctx, space)?;
    let (key, aad) = handoff_key(ctx, space, commit, me)?;
    let opened = key
        .open(&AeadNonce::ZERO, &aad, sealed)
        .map_err(|_| Outcome::HeaderMismatch)?;
    let (signed, notices): (Signed<Handoff>, Vec<crate::ops::StandingNotice>) =
        rtk_codec::from_slice(&opened)?;
    let handoff = signed
        .verify(committer_key)
        .map_err(|_| Outcome::HeaderMismatch)?;
    if handoff.notice_digest
        != rtk_proto::tagged_digest("ratatoskr.sdk.standing-notices", &notices)?
        || handoff.space != space
        || handoff.commit != commit
        || handoff.newcomer != me
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let labels = handoff.labels.clone();
    let state = handoff.state.clone();
    crate::trust::follow(ctx, space, &handoff.roots)?;
    for facts in &handoff.departed {
        // What this device holds may end before the device or the key that signed. Facts that do not
        // extend it are older, and it keeps its own.
        let recorded = crate::device_history::take_card(ctx, facts.clone(), |facts| {
            crate::facts::record_signer(ctx.tx, &ctx.inner.trust, ctx.now, facts)
        });
        match crate::receive::verdict(recorded)? {
            Ok(()) | Err(Outcome::PolicyInputStale) => {}
            Err(outcome) => return Err(outcome.into()),
        }
    }
    let group = with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?))?;
    let here = crate::chain::placed(ctx.tx, space, &group.members)?;
    let by = crate::chain::slot(ctx.tx, space, committer.1, committer.0)?;
    check_admissions(&state, &here, me, commit, group.epoch, (by, committer.1))?;
    crate::space_management::check_leaving(&state.leaving, &group.members)?;
    check_documents(ctx, space, &state, &group.members)?;
    crate::reporting::verify_held(space, &state.policy, &group.members)?;
    crate::bridge_approval::check_held(&state.policy, &state.bridges, &group.members, commit)?;
    // Nobody signs that a stop was lifted, and one member says it here. Until another confirms it, or
    // the log shows it, this device goes on keeping to the stops it knew.
    let mut stops = BTreeMap::new();
    if let Some(held) = held {
        let shared = missed::shared(ctx.tx, space)?;
        if !crate::governance::continues(
            ctx,
            shared
                .as_ref()
                .map(|(policy, statement)| (policy, statement)),
            (&held.policy, &held.policy_statement),
            (&state.policy, &state.statement),
        )? {
            return Err(Outcome::HeaderMismatch.into());
        }
        if let Some((shared, _)) = &shared {
            let known = (shared, &held.policy);
            crate::governance::forget_bindings(ctx.tx, space, known, &state.policy)?;
        }
        stops = crate::andon::known(ctx.tx, space)?;
        crate::approval::returned(ctx.tx, space, commit)?;
    }

    // A readmission rolls no author back, and does not refresh an old decision with its own time.
    crate::derivation::take_over(
        ctx,
        space,
        &state.derivatives,
        &state.derivative_floors,
        &handoff.missed,
        confirmed_return,
    )?;
    // Whatever this device kept from an earlier stay in the space is not the space's state now.
    crate::ops::inherit_registers(
        ctx.tx,
        space,
        commit,
        handoff.registers.clone(),
        handoff.register_ends.clone(),
        &handoff.unseen_bases,
    )?;
    crate::request_close::install(ctx.tx, space, &state.requests)?;
    install(ctx, space, &state)?;
    crate::ops::install_notices(ctx, space, commit, &notices)?;
    crate::ops::keep_left_out(ctx.tx, space, handoff.notices_left_out)?;
    crate::space_management::install_thread_rules(ctx.tx, space, &handoff.threads)?;
    crate::succession::late::take_handed(
        ctx,
        space,
        (committer.1, committer.0),
        handoff.late.clone(),
    )?;
    crate::capability::handed(ctx.tx, &space::load(ctx.tx, space)?, commit)?;
    crate::bridge_approval::replace(ctx.tx, space, commit, &state.bridges)?;
    for (&device, &binding) in &state.bridge_admissions {
        let member = here
            .iter()
            .find(|member| member.device == device)
            .ok_or(Outcome::HeaderMismatch)?;
        if !binding.agrees_with(ctx.tx, member, heads)? {
            return Err(Outcome::HeaderMismatch.into());
        }
        crate::let_in::found(ctx.tx, space, device, binding, ctx.now)?;
    }
    #[cfg(feature = "calls")]
    crate::calls::snapshot::install(ctx, space, state.calls.as_deref(), &group)?;
    for of in [ADMISSION, ASKERS, WAITING] {
        ctx.tx.delete_prefix(of, space.as_bytes())?;
    }
    for of in [EVIDENCE, DOUBT] {
        ctx.tx.delete(of, space.as_bytes())?;
    }
    let handed = (&handoff.missed, handoff.hole);
    missed::replace(
        ctx,
        space,
        commit,
        (committer.1, committer.0),
        handed,
        held.is_some(),
    )?;
    handoff.restrictions.clone().unwrap_or_default().take(
        ctx.tx,
        space,
        commit,
        space.as_bytes(),
    )?;
    crate::verification::joined(ctx.tx, space)?;
    put_admissions(ctx, space, &state.admissions)?;
    // What is held now is exactly what was handed over, so the digest to compare is its.
    let digest = state.digest()?;
    if capture(ctx, space)?.digest()? != digest {
        return Err(Outcome::HeaderMismatch.into());
    }
    if let Some(of) = state.admissions.get(&me) {
        ctx.tx.put(HANDOFF, space.as_bytes(), &signed)?;
        let doubt = Doubt {
            of: *of,
            told: handoff.missed.clone(),
            returned: held.is_some(),
            agreed: false,
            untold: BTreeSet::new(),
            asked: 0,
            asked_at: None,
        };
        ctx.tx.put(DOUBT, space.as_bytes(), &doubt)?;
    }
    // One that the state has as well ends in the log.
    stops.retain(|scope, stop| state.andons.get(scope) != Some(stop));
    crate::andon::keep(ctx.tx, space, &stops)?;
    ctx.tx.put(
        VIEW,
        space.as_bytes(),
        &View {
            starts: BTreeMap::from([(group.epoch, digest)]),
            anchored: None,
        },
    )?;
    crate::verification::epoch_started(ctx, space, group.epoch, &group.members)?;
    crate::derivation::say_again(ctx, space)?;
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
fn check_documents(
    ctx: &Ctx<'_>,
    space: SpaceId,
    state: &State,
    roster: &[DeviceCertificate],
) -> Result<()> {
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
        crate::space_management::verify_pending(ctx, space, (*device, roster), change)?;
    }
    crate::governance::verify_held(ctx, space, policy)
}

/// A sequenced anchor of `author`. Once it settles what this device was handed, a second member says the
/// same as the one that admitted it, and has read whatever that one may have kept from it.
pub(crate) fn receive_anchor(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &crate::state_control::Author,
    bytes: &[u8],
) -> Result<()> {
    let open = unconfirmed(ctx, space)?.is_some();
    judge_anchor(ctx, space, author, bytes)?;
    if open && unconfirmed(ctx, space)?.is_none() {
        crate::andon::keep(ctx.tx, space, &BTreeMap::new())?;
        crate::contradiction::confirmed_by(ctx.tx, space, author.principal)?;
    }
    Ok(())
}

/// Judge an anchor by the one rule every receiver applies.
fn judge_anchor(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &crate::state_control::Author,
    bytes: &[u8],
) -> Result<()> {
    let anchor: Anchor = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    let current = with_space_mls(ctx, space, |p, v| {
        Ok(Group::from_space(space).info(p, v)?.epoch)
    })?;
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
    let complete = anchor.missed.is_empty();
    let sender = author.principal;
    let device = crate::chain::slot(ctx.tx, space, sender, author.device)?;
    let me = crate::chain::own_slot(ctx, space)?;
    // What one read and the other did not may explain a difference. Nothing explains one between two
    // that lack the same.
    if agrees == Some(false)
        && anchor
            .missed
            .is_same(&missed::stated(ctx.tx, space, anchor.epoch)?)
    {
        return conflict(ctx, space, sender, anchor.epoch);
    }
    let open = admissions(ctx.tx, space)?;
    if open.contains_key(&device) {
        // Only a holder whose own state is confirmed vouches for it.
        return Err(Outcome::PolicyInputStale.into());
    }
    let mine = open.get(&me);
    let resting = unconfirmed(ctx, space)?;
    let source = resting.is_some_and(|of| sources(&open, &of).contains(&sender));
    let own_word = source || device == me;
    if let Some(agrees) = agrees
        && !own_word
        && let Some(mut doubt) = doubt(ctx.tx, space)?
    {
        doubt.hears(&anchor.missed, agrees);
        match doubt.is_settled() {
            true => ctx.tx.delete(DOUBT, space.as_bytes())?,
            false => ctx.tx.put(DOUBT, space.as_bytes(), &doubt)?,
        }
    }
    if agrees == Some(false) && complete {
        // One whose admission rests on its committer's word alone may have been handed a false state,
        // whatever that member said it lacks. It takes neither word, and returns through neither. One
        // that came back knew that member: what it was told is missing explains the difference, and it
        // returns once more when its time has come.
        if let Some(mine) = mine
            && missed::hole(ctx.tx, space)?.is_none()
            && missed::came_back(ctx.tx, space)?.is_none()
        {
            if let Some(seq) = missed::inherited_gap(ctx.tx, space)? {
                // The signed handoff already disclosed the missing frame.
                // Ask for a replacement covering it, then require confirmation.
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Control,
                    "requesting readmission for a disclosed gap in the handoff",
                    space,
                    seq
                );
            } else {
                for party in sources(&open, mine).into_iter().chain([sender]) {
                    crate::contradiction::concerns(ctx, space, party)?;
                }
            }
            return space::contradict_with(ctx, space, missed::BEHIND);
        }
        return missed::differed(ctx.tx, space, anchor.epoch);
    }
    if agrees == Some(true) && complete && !own_word {
        missed::agreed(ctx.tx, space, anchor.epoch)?;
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
        .collect::<BTreeMap<_, _>>();
    put_admissions(ctx, space, &left)
}
/// Whether this device came back to `space` because it may have missed a stop, and has no more than the
/// word of the member that let it in for the state it holds.
pub(crate) fn returned_unconfirmed(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(missed::came_back(ctx.tx, space)? == Some(true) && unconfirmed(ctx, space)?.is_some())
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
    if admission(ctx.tx, space, crate::chain::own_slot(ctx, space)?)?.is_some() {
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

pub(crate) fn is_open(tx: &Tx<'_>, id: OutboxId) -> Result<bool> {
    Ok(outbox::load(tx, id)?.is_some_and(|entry| {
        matches!(
            entry.state,
            EntryState::Queued | EntryState::Prepared { .. }
        )
    }))
}

/// The devices in `space` whose word about its state counts, by their places.
fn holders(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<DeviceCertificate>> {
    let policy = space::load(ctx.tx, space)?.policy;
    let roster = space::roster(ctx, space)?;
    let here = crate::chain::placed(ctx.tx, space, &roster)?;
    Ok(crate::join_link::holders(&policy, &here))
}

/// A sequenced request for an anchor from the device at the place `device`. If its admission is settled, it doubts what it was
/// handed: that changes nothing members agree on, and members answer it as they do an open one.
pub(crate) fn receive_request(ctx: &mut Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    let at = ctx.now;
    let Some(mut of) = admission(ctx.tx, space, device)? else {
        if device == crate::chain::own_slot(ctx, space)? {
            return Ok(());
        }
        let key = key(space, device);
        let asker = missed::Asker::asks(ctx.tx.get(ASKERS, &key)?, Seq(0), at);
        ctx.tx.put(ASKERS, &key, &asker)?;
        if asker.may_have(ANSWERS) {
            ctx.tx.put(WAITING, &key, &())?;
            ctx.tx.put(DUE, space.as_bytes(), &())?;
        }
        return Ok(());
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

/// After an item of `space` was applied: queue the anchor this device owes an open admission.
pub(crate) fn after_item(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    evidence_settled(ctx, space)?;
    // One that may be behind vouches for nobody, and answers once it has read what it lacks. Nor does
    // one that keeps to a stop which its state does not have.
    if !ctx.tx.exists(DUE, space.as_bytes())? || crate::andon::held_here(ctx, space)? {
        return Ok(());
    }
    ctx.tx.delete(DUE, space.as_bytes())?;
    let waiting = ctx.tx.scan::<()>(WAITING, space.as_bytes())?;
    ctx.tx.delete_prefix(WAITING, space.as_bytes())?;
    let open = admissions(ctx.tx, space)?;
    let me = crate::chain::own_slot(ctx, space)?;
    if open.is_empty() && waiting.is_empty()
        || open.contains_key(&me)
        || space::find(ctx.tx, space)?.is_none_or(|record| !record.is_operational())
    {
        return Ok(());
    }
    let policy = space::load(ctx.tx, space)?.policy;
    let roster = space::roster(ctx, space)?;
    let roster = crate::chain::placed(ctx.tx, space, &roster)?;
    // One device answers for a principal: the lowest of those whose own state is confirmed. A doubt of
    // its own no device settles, so another one of its principal answers that.
    let answering = |asker: Option<DeviceId>| -> BTreeMap<PrincipalId, DeviceId> {
        let mut holders: Vec<_> = crate::join_link::holders(&policy, &roster);
        holders.retain(|of| Some(of.device) != asker && !open.contains_key(&of.device));
        holders.sort_unstable_by_key(|of| std::cmp::Reverse(of.device));
        holders
            .into_iter()
            .map(|of| (of.principal, of.device))
            .collect()
    };
    let principal = ctx.principal()?;
    let view = view(ctx.tx, space)?;
    let on_its_way = match view.anchored {
        Some((id, epoch)) => is_open(ctx.tx, id)?.then_some(epoch),
        None => None,
    };
    // The latest cut serves every open admission at once.
    let Some((latest, _)) = view.starts.last_key_value() else {
        return Ok(());
    };
    let mut owed = false;
    let holders = answering(None);
    for of in open.values() {
        let asked = (of.seq, of.asked);
        owed |= holders.get(&principal) == Some(&me)
            && on_its_way.is_none_or(|epoch| epoch < of.epoch)
            && answers(space, asked, principal, holders.keys(), &sources(&open, of))?;
    }
    // One that lacks something says so. Whether its word ends the doubt, the one that asks can tell.
    for (key, ()) in waiting {
        let device: [u8; 16] = crate::store::exact(&key[16..], "asking device")?;
        let device = DeviceId::from_bytes(device);
        let Some(mut asker) = ctx.tx.get::<missed::Asker>(ASKERS, &key)? else {
            continue;
        };
        if !roster.iter().any(|member| member.device == device) {
            continue;
        }
        let asked = (Seq(0), asker.times.saturating_sub(1));
        let holders = answering(Some(device));
        if holders.get(&principal) == Some(&me)
            && on_its_way.is_none_or(|epoch| epoch < *latest)
            && answers(space, asked, principal, holders.keys(), &BTreeSet::new())?
        {
            asker.has_one_more();
            ctx.tx.put(ASKERS, &key, &asker)?;
            owed = true;
        }
    }
    if owed {
        queue_anchor(ctx, space, *latest)?;
    }
    Ok(())
}

/// Whether `principal` is among those that answer an admission at `seq` whose device asked `asked`
/// times, by a digest every member ranks alike.
fn answers<'a>(
    space: SpaceId,
    (seq, asked): (Seq, u32),
    principal: PrincipalId,
    holders: impl Iterator<Item = &'a PrincipalId>,
    sources: &BTreeSet<PrincipalId>,
) -> Result<bool> {
    let rank = |holder: &PrincipalId| -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.state-answering",
            &(space, seq, holder),
        )?)
    };
    if sources.contains(&principal) {
        return Ok(false);
    }
    let own = rank(&principal)?;
    let circle = ANSWERING.saturating_mul(4usize.saturating_pow(asked));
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
    let missed = missed::stated(ctx.tx, space, epoch)?;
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
    /// A false sender position at the named device's Add.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_add: Option<(DeviceId, u64)>,
    /// Role versions put in place of the held ones.
    pub roles: BTreeMap<String, Signed<crate::RoleEdit>>,
    /// Whether the stops in force are left out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub without_stops: bool,
    /// Omit restrictions applied after the grants were issued.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub without_wake_bounds: bool,
    /// Grants put beside the held ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Signed<crate::GrantIssuance>>,
    /// What it says of these authors' decisions on derivatives: a projection in place of what it holds of
    /// them, or nothing at all.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub decisions: BTreeMap<PrincipalId, Option<rtk_policy::ConsentProjection>>,
    /// What it says that it went on without, in place of the truth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gaps: Option<BTreeSet<Seq>>,
    /// Where it says that the authority in force was replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_at: Option<Seq>,
    /// A speaking policy put in place of the held one.
    #[cfg(feature = "calls")]
    pub speaking: Option<crate::calls::SpeakingPolicy>,
}
#[cfg(feature = "test-support")]
fn falsified(ctx: &Ctx<'_>, space: SpaceId, mut state: State) -> Result<State> {
    let Some(lie) = ctx.tx.get::<FalseState>(FALSIFIED, space.as_bytes())? else {
        return Ok(state);
    };
    if let Some((device, position)) = lie.at_add {
        let binding = state
            .bridge_admissions
            .get_mut(&device)
            .ok_or(Outcome::NotFound)?;
        binding.heard_before.position = position;
    }
    if lie.without_stops {
        state.andons.clear();
    }
    if lie.without_wake_bounds {
        state.policy.grant_wake_bounds.clear();
    }
    state.policy.grants.extend(lie.grants);
    for (author, decision) in lie.decisions {
        state.derivative_floors.remove(&author);
        state.derivatives.remove(&author);
        if let Some(decision) = decision {
            let proof = crate::derivation::Proof::unsigned(decision);
            state.derivatives.insert(author, proof);
        }
    }
    for (name, role) in lie.roles {
        // It hands over the record of that very version, if it holds one.
        match crate::governance::audit(ctx.tx, &role.statement)? {
            Some(audit) => state.audits.insert(name.clone(), audit),
            None => state.audits.remove(&name),
        };
        state.policy.roles.insert(name, role);
    }
    if let (Some(at), Some(replaced)) = (lie.replaced_at, &mut state.policy.replacement) {
        replaced.since = at;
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
            let epoch = with_space_mls(ctx, space, |p, v| {
                Ok(Group::from_space(space).info(p, v)?.epoch)
            })?;
            let state = capture(ctx, space)?;
            let digest = falsified(ctx, space, state)?.digest()?;
            Ok(rtk_codec::to_vec(&Anchor {
                epoch,
                digest,
                missed: missed::Missed::default(),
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
    /// than an answer normally takes, and for copies of what it went on without. A driver calls this
    /// periodically; each request reaches more of the members. Returns the queued requests.
    pub async fn request_state_confirmations(&self) -> Result<Vec<OutboxId>> {
        self.run_changed(|ctx| {
            let mut queued = Vec::new();
            for record in space::all(ctx.tx)? {
                if !record.is_operational() {
                    continue;
                }
                let me = crate::chain::own_slot(ctx, record.space)?;
                let alone = holders(ctx, record.space)?
                    .iter()
                    .all(|member| member.device == me);
                queued.extend(missed::due(ctx, &record, alone)?);
                let admitted = admission(ctx.tx, record.space, me)?;
                let doubted = doubt(ctx.tx, record.space)?.filter(|_| admitted.is_none());
                let ask = match (&admitted, &doubted) {
                    (Some(of), _) => {
                        let since = of.asked_at.unwrap_or(record.opened_at);
                        ctx.now >= since.saturating_add(PATIENCE)
                    }
                    // Those who read what it may lack can be away for long, or gone.
                    (None, Some(doubt)) => {
                        let since = doubt.asked_at.filter(|at| *at <= ctx.now);
                        since.is_none_or(|at| {
                            ctx.now >= at.saturating_add(missed::patience(doubt.asked))
                        })
                    }
                    (None, None) => false,
                };
                if ask && space::load(ctx.tx, record.space)?.is_operational() {
                    if let Some(mut doubt) = doubted {
                        doubt.asked = doubt.asked.saturating_add(1);
                        doubt.asked_at = Some(ctx.now);
                        ctx.tx.put(DOUBT, record.space.as_bytes(), &doubt)?;
                    }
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
