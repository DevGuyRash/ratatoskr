//! A change that nobody had seen when the members went on without their old server's stores (PRD
//! §18.4). The quorum waits for nobody, so somebody who was away can still come with one. What it
//! takes away is taken in the new space too, by the ordinary governed changes of whoever may make
//! them. What it gives stays dropped.
//!
//! The list goes to every member of the new space as a sealed message. A change that its own signed
//! message proves ([`proof`]) counts without anybody's decision. The others are only the word of
//! whoever brought them, so they wait for an administrator. No change counts twice: an
//! administrator who takes a restriction back later is not overruled by a list that comes again.
use super::{
    fresh, lost,
    past::{self, Change, Later, Settings, Taking},
    proof,
};
use crate::{
    AndonScope, AuthorityRules, Endpoint, OutboxId, Result, RoleMutation, RoleWrite, SdkError,
    endpoint::Ctx,
    space::{self, SpaceKind, SpaceRecord},
    space_management::PolicyChange,
};
use rtk_broker::succession::fresh::{Assembly as Archive, LaterChange, LaterChanges};
use rtk_proto::{AndonControl, ControlPayload, Payload, Signed};
use rtk_types::{
    DeviceId, DurationMs, Generation, MessageRef, Outcome, PrincipalId, RetentionClass, Seq,
    SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// What was brought to a space after its opening.
const LATE: &str = "succession-late-changes";
pub(crate) const CONTROL: &str = "rtk-sdk.succession-late/1";
/// Changes remembered for each person who brought some, also the ones that are settled. Nobody can
/// fill the list for the others.
const MOST: usize = 256;
/// How long the other devices leave a change to the one whose person brought or accepted it.
const TURN: DurationMs = DurationMs::from_mins(10);

#[derive(Serialize, Deserialize)]
enum Said {
    List(Signed<LaterChanges>),
    /// An administrator's decision on changes of a list.
    Decided {
        changes: BTreeSet<[u8; 32]>,
        accept: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum State {
    /// It waits for a person.
    Open,
    /// It counts and is not made yet.
    Agreed,
    /// An administrator did not believe it. Only a proof brings it up again.
    Declined,
    /// Made or without an object. It never comes up again.
    Closed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    later: Later,
    /// Whose device says so.
    by: PrincipalId,
    /// The message that brought it.
    message: MessageRef,
    /// Whose turn it is first to make it, and since when.
    turn: (PrincipalId, DeviceId),
    since: Timestamp,
    state: State,
    /// Where the message stands that proves it.
    proof: Option<Seq>,
}

impl Entry {
    /// Whether `later` is the same change. Whoever brings a list names the position, so a proven
    /// change goes by its message: another position must not make it count once more.
    fn is(&self, later: &Later, proof: Option<Seq>) -> bool {
        self.later == *later
            || self.later.change == later.change
                && match (self.proof, proof) {
                    (Some(held), Some(new)) => held == new,
                    (None, Some(new)) => new <= self.later.position,
                    (Some(held), None) => held <= later.position,
                    (None, None) => false,
                }
    }

    /// Whether a proof still makes a difference.
    fn undecided(&self) -> bool {
        matches!(self.state, State::Open | State::Declined)
    }
}

/// A change that came late.
pub struct LateChange {
    pub change: LaterChange,
    /// Where its own signed message stands, if that shows it.
    pub proven: Option<Seq>,
}

/// A list of changes that waits for an administrator.
pub struct WaitingChanges {
    pub message: MessageRef,
    /// Whose word they are.
    pub by: PrincipalId,
    pub changes: Vec<String>,
    /// Whether this device's person can decide.
    pub may_decide: bool,
}

/// One change that this device queued. A commit and a message reach the server differently.
pub enum LateStep {
    Commit(OutboxId),
    Message(OutboxId),
}

/// Where the later changes stand in the new space.
#[derive(Default)]
pub struct LateList {
    /// What this call queued. Nothing is left for this device to do where it is `None`.
    pub queued: Option<(String, LateStep)>,
    /// What takes something away and needs somebody with other rights.
    pub refused: Vec<String>,
}

enum Act {
    Remove(DeviceId),
    Role(RoleWrite),
    Rules(Generation, Box<PolicyChange>),
    Limits(PrincipalId, Box<AuthorityRules>),
    Stop(AndonScope, AndonControl),
    NoReports,
}

fn digest(later: &Later) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.succession.late/1",
        later,
    )?)
}

fn entries(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<Entry>> {
    Ok(ctx.tx.get(LATE, space.as_bytes())?.unwrap_or_default())
}

fn archive(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Archive>> {
    ctx.tx.get(fresh::ARCHIVE, space.as_bytes())
}

/// In a space of two nobody administers, and both are asked.
fn decides(record: &SpaceRecord, person: PrincipalId, at: Timestamp) -> bool {
    matches!(record.policy.kind, SpaceKind::Direct { .. })
        || record.policy.holds_at(person, "space:admin", at)
}

/// The changes in `account` that the members of `space` did not know when they agreed.
fn unknown(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    account: Signed<LaterChanges>,
) -> Result<Vec<(Later, PrincipalId, LateChange)>> {
    let active = fresh::live(ctx.tx, space)?.ok_or(Outcome::NotFound)?;
    let (source, at) = {
        let statement = &active.plan.statement;
        (statement.space, statement.anchor.seq)
    };
    let saved = archive(ctx, space)?.ok_or(Outcome::NotFound)?;
    let offer = &saved.certificate.offer.statement;
    let agreed = fresh::agreed_later(offer, &saved.certificate.ballots, at)?
        .ok_or(Outcome::CapabilityAbsent)?;
    let devices = offer.lost.as_ref().ok_or(Outcome::Fenced)?.devices();
    let proofs = account.statement.proofs.clone();
    let by = devices
        .get(&account.statement.device)
        .ok_or(Outcome::PolicyDenied)?
        .0;
    let mut found = past::known(offer, &devices, &[account], at)?;
    found.retain(|(later, _)| !agreed.contains(later));
    let shown = past::shown(&found, &devices);
    let old = space::load(ctx.tx, source)?;
    // Whoever no longer knows the rules of that time cannot judge a proof.
    let before = past::sealed_at(ctx.tx, &old, at)
        .ok()
        .map(|rules| proof::Before {
            space: source,
            at,
            policy: rules.policy,
            devices,
            earlier: Default::default(),
        });
    let mut result = Vec::new();
    for ((later, _), change) in found.into_iter().zip(shown) {
        let proven = match &before {
            Some(before) => proof::holds(ctx, before, &later, &proofs)?,
            None => None,
        };
        result.push((later, by, LateChange { change, proven }));
    }
    Ok(result)
}

/// A list or a decision reached `record`'s space.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    message: MessageRef,
    from: (PrincipalId, DeviceId),
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let space = record.space;
    // Whoever came after the move has nothing to compare it with.
    if archive(ctx, space)?.is_none() {
        return Ok(());
    }
    let mut held = entries(ctx, space)?;
    match rtk_codec::from_slice::<Said>(bytes)? {
        Said::List(account) => {
            for (later, by, late) in unknown(ctx, space, account)? {
                if !late.change.applied {
                    continue;
                }
                let state = if late.proven.is_some() {
                    State::Agreed
                } else {
                    State::Open
                };
                let room = held.iter().filter(|entry| entry.by == by).count() < MOST;
                match held.iter_mut().find(|entry| entry.is(&later, late.proven)) {
                    Some(entry) if entry.undecided() && late.proven.is_some() => {
                        (entry.state, entry.turn, entry.since) = (state, from, ctx.now);
                        entry.proof = late.proven;
                    }
                    Some(_) => {}
                    None if room => held.push(Entry {
                        later,
                        by,
                        message,
                        turn: from,
                        since: ctx.now,
                        state,
                        proof: late.proven,
                    }),
                    None => return Err(Outcome::Overloaded.into()),
                }
            }
        }
        Said::Decided { changes, accept } => {
            if !decides(record, from.0, at) {
                return Err(Outcome::PolicyDenied.into());
            }
            for entry in held.iter_mut().filter(|entry| entry.state == State::Open) {
                if changes.contains(&digest(&entry.later)?) {
                    entry.state = if accept {
                        State::Agreed
                    } else {
                        State::Declined
                    };
                    (entry.turn, entry.since) = (from, ctx.now);
                }
            }
        }
    }
    // A deletion time reaches every device's own copy of the old messages at once.
    let due: Vec<_> = held
        .iter_mut()
        .filter(|entry| {
            entry.state == State::Agreed
                && matches!(&entry.later.change, Change::Taken(taking)
                    if matches!(**taking, Taking::Deadline(_)))
        })
        .map(|entry| {
            entry.state = State::Closed;
            entry.later.clone()
        })
        .collect();
    if !due.is_empty() {
        let source = fresh::live(ctx.tx, space)?
            .ok_or(Outcome::NotFound)?
            .plan
            .statement
            .space;
        lost::apply_deadlines(ctx, source, &past::deadlines(&due))?;
    }
    ctx.tx.put(LATE, space.as_bytes(), &held)
}

/// After every item of `space`: what it made, or what has no object there any more, is done.
pub(crate) fn settle(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut held = entries(ctx, space)?;
    if !held
        .iter()
        .any(|entry| matches!(entry.state, State::Open | State::Agreed))
        || !space::load(ctx.tx, space)?.is_operational()
    {
        return Ok(());
    }
    let mut changed = false;
    for entry in &mut held {
        let deadline = matches!(&entry.later.change, Change::Taken(taking)
            if matches!(**taking, Taking::Deadline(_)));
        if matches!(entry.state, State::Open | State::Agreed)
            && !deadline
            && missing(ctx, space, &entry.later)?.is_empty()
        {
            entry.state = State::Closed;
            changed = true;
        }
    }
    if changed {
        ctx.tx.put(LATE, space.as_bytes(), &held)?;
    }
    Ok(())
}

fn text(ctx: &Ctx<'_>, space: SpaceId, later: &Later) -> Result<String> {
    let Change::Taken(taking) = &later.change else {
        return Ok(String::new());
    };
    let saved = archive(ctx, space)?.ok_or(Outcome::NotFound)?;
    let lost = saved.certificate.offer.statement.lost;
    Ok(past::describe(
        taking,
        &lost.ok_or(Outcome::Fenced)?.devices(),
    ))
}

/// What is still to be done in `space` for `later`, compared with its rules as they are now.
fn missing(ctx: &mut Ctx<'_>, space: SpaceId, later: &Later) -> Result<Vec<Act>> {
    let Change::Taken(taking) = &later.change else {
        return Ok(Vec::new());
    };
    let saved = archive(ctx, space)?.ok_or(Outcome::NotFound)?;
    let lost = saved
        .certificate
        .offer
        .statement
        .lost
        .as_ref()
        .ok_or(Outcome::Fenced)?;
    let record = space::load(ctx.tx, space)?;
    let policy = &record.policy;
    let roster = space::shown_roster(ctx, space)?;
    let gone = |person: PrincipalId, device: Option<DeviceId>| -> Result<Vec<Act>> {
        roster
            .iter()
            .filter(|cert| {
                cert.principal == person && device.is_none_or(|device| cert.device == device)
            })
            .map(|cert| {
                let slot = crate::chain::slot(ctx.tx, space, person, cert.device)?;
                Ok(Act::Remove(slot))
            })
            .collect()
    };
    Ok(match &**taking {
        Taking::Person(person) => gone(*person, None)?,
        Taking::Limits(person, rules) if rules.revoked => gone(*person, None)?,
        Taking::Device(slot) => match lost.roster.get(slot) {
            Some(cert) => gone(cert.statement.principal, Some(cert.statement.device))?,
            None => Vec::new(),
        },
        Taking::Limits(person, rules) if policy.rights.contains_key(person) => {
            let held = policy
                .rules(*person)
                .map(std::borrow::Cow::into_owned)
                .unwrap_or_default();
            let both = past::stricter(&held, rules, &space::expected_rights(policy, *person));
            if past::same_limits(&both, &held) {
                Vec::new()
            } else {
                vec![Act::Limits(*person, Box::new(both))]
            }
        }
        Taking::Limits(..) | Taking::Deadline(_) => Vec::new(),
        Taking::Role(after) => match policy.roles.get(&after.role) {
            Some(held) => {
                let both = past::narrower(&held.statement, after);
                if past::same_role(&both, &held.statement) {
                    Vec::new()
                } else {
                    vec![Act::Role(write(both))]
                }
            }
            None => Vec::new(),
        },
        Taking::NoRole(name) => match policy.roles.get(name) {
            Some(held) if !held.statement.holders.is_empty() => {
                let mut role = held.statement.clone();
                role.holders.clear();
                vec![Act::Role(write(role))]
            }
            _ => Vec::new(),
        },
        Taking::Settings(after) => {
            let held = Settings::of(policy, &record.group);
            let mut both = held.stricter(after);
            both.keep_witnesses(policy.witness_k, &record.group);
            if both == held {
                Vec::new()
            } else {
                let (mut next, mut group) = (policy.clone(), record.group.clone());
                both.set(&mut next, &mut group);
                let change = PolicyChange {
                    policy: (next.policy != policy.policy).then(|| next.policy.clone()),
                    retention: (next.retention_ceiling != policy.retention_ceiling)
                        .then(|| RetentionClass::new(next.retention_floor, next.retention_ceiling))
                        .flatten(),
                    group: (group != record.group).then_some(group),
                    witness_k: (next.witness_k != policy.witness_k).then_some(next.witness_k),
                    kt_max_staleness: (next.kt_max_staleness != policy.kt_max_staleness)
                        .then_some(next.kt_max_staleness),
                    approval_threshold: (next.approval_threshold != policy.approval_threshold)
                        .then_some(next.approval_threshold),
                    linked_ceiling: (next.linked_ceiling != policy.linked_ceiling)
                        .then_some(next.linked_ceiling),
                    ..Default::default()
                };
                vec![Act::Rules(policy.generation, Box::new(change))]
            }
        }
        Taking::Reporting => {
            let off = |p: &crate::ReportingPolicy| p.recipient.is_none();
            if policy.reporting.as_ref().is_some_and(off) {
                Vec::new()
            } else {
                vec![Act::NoReports]
            }
        }
        Taking::Stop(scope, raised) => {
            let held = crate::andon::held(ctx.tx, space)?
                .get(scope)
                .copied()
                .unwrap_or_default();
            let mut acts = Vec::new();
            if raised.pause_dispatch && !held.pause_dispatch {
                acts.push(Act::Stop(*scope, AndonControl::PauseDispatch));
            }
            if raised.stop_execution && !held.stop_execution {
                acts.push(Act::Stop(*scope, AndonControl::StopExecution));
            }
            acts
        }
    })
}

fn write(role: crate::RoleEdit) -> RoleWrite {
    RoleWrite {
        role: role.role,
        expected: role.version,
        rights: role.rights,
        constraints: role.constraints,
        holders: role.holders,
        parents: role.parents,
        expires: role.expires,
        reason: "A restriction from the former server's time that became known late".into(),
        stop: BTreeSet::new(),
    }
}

impl Endpoint {
    /// Read what somebody who was away knows of changes after the agreed position, and hand it to
    /// the members of the new space. Nothing is sent if they have every change of it already.
    pub async fn bring_late(
        &self,
        space: SpaceId,
        account: Signed<LaterChanges>,
    ) -> Result<(Vec<LateChange>, Option<OutboxId>)> {
        self.run_changed(move |ctx| {
            let found = unknown(ctx, space, account.clone())?;
            let held = entries(ctx, space)?;
            let new = found.iter().any(|(later, _, late)| {
                late.change.applied
                    && held
                        .iter()
                        .find(|entry| entry.is(later, late.proven))
                        .is_none_or(|entry| late.proven.is_some() && entry.undecided())
            });
            let queued = if new {
                Some(queue(ctx, space, &Said::List(account))?)
            } else {
                None
            };
            Ok((found.into_iter().map(|(_, _, late)| late).collect(), queued))
        })
        .await
    }

    /// The lists in `space` that wait for an administrator.
    pub async fn waiting_changes(&self, space: SpaceId) -> Result<Vec<WaitingChanges>> {
        self.run(move |ctx| {
            let mut lists: Vec<WaitingChanges> = Vec::new();
            for entry in entries(ctx, space)? {
                if entry.state != State::Open {
                    continue;
                }
                let text = text(ctx, space, &entry.later)?;
                match lists.iter_mut().find(|list| list.message == entry.message) {
                    Some(list) => list.changes.push(text),
                    None => {
                        let record = space::load(ctx.tx, space)?;
                        lists.push(WaitingChanges {
                            message: entry.message,
                            by: entry.by,
                            changes: vec![text],
                            may_decide: decides(&record, ctx.principal()?, ctx.now),
                        });
                    }
                }
            }
            Ok(lists)
        })
        .await
    }

    /// Accept or decline what is open of the list at `position`. Every member follows it.
    pub async fn decide_late(
        &self,
        space: SpaceId,
        position: Seq,
        accept: bool,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if !decides(&record, ctx.principal()?, ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            let changes = entries(ctx, space)?
                .iter()
                .filter(|entry| entry.state == State::Open && entry.message.seq == position)
                .map(|entry| digest(&entry.later))
                .collect::<Result<BTreeSet<_>>>()?;
            if changes.is_empty() {
                return Err(Outcome::NotFound.into());
            }
            queue(ctx, space, &Said::Decided { changes, accept })
        })
        .await
    }

    /// The spaces where this device should make a change now.
    pub async fn late_due(&self) -> Result<Vec<SpaceId>> {
        self.run(|ctx| {
            let me = (ctx.principal()?, ctx.inner.device);
            let mut due = Vec::new();
            for (key, held) in ctx.tx.scan::<Vec<Entry>>(LATE, &[])? {
                if held.iter().any(|entry| {
                    entry.state == State::Agreed
                        && (entry.turn == me || entry.since.saturating_add(TURN) <= ctx.now)
                }) {
                    let space = crate::store::exact(&key, "late changes")?;
                    due.push(SpaceId::from_bytes(space));
                }
            }
            Ok(due)
        })
        .await
    }

    /// Queue the next restriction that counts in the new space, is not made yet and that this
    /// device may make. Ask again once it is applied here.
    pub async fn take_late(&self, space: SpaceId) -> Result<LateList> {
        let mut list = LateList::default();
        let acts = self
            .run(move |ctx| {
                let mut acts = Vec::new();
                for entry in entries(ctx, space)? {
                    if entry.state == State::Agreed {
                        let text = text(ctx, space, &entry.later)?;
                        let found = missing(ctx, space, &entry.later)?;
                        acts.extend(found.into_iter().map(|act| (text.clone(), act)));
                    }
                }
                Ok(acts)
            })
            .await?;
        for (text, act) in acts {
            let done: Result<LateStep> = match act {
                Act::Remove(slot) => self
                    .queue_native_removal(space, slot)
                    .await
                    .map(LateStep::Commit),
                Act::Role(write) => self
                    .write_role(space, write, RoleMutation::Edit)
                    .await
                    .map(LateStep::Message),
                Act::Rules(base, change) => self
                    .change_space_policy(space, base, *change)
                    .await
                    .map(|(id, _)| LateStep::Commit(id)),
                Act::Limits(person, rules) => self
                    .run_changed(move |ctx| {
                        crate::authority::queue_authority(ctx, space, person, *rules)
                    })
                    .await
                    .map(LateStep::Message),
                Act::NoReports => self
                    .run_changed(move |ctx| {
                        let recipient = None;
                        crate::reporting::declare(ctx, crate::ReportingPolicy { space, recipient })
                    })
                    .await
                    .map(LateStep::Message),
                Act::Stop(scope, control) => self
                    .andon(space, scope, control, true)
                    .await
                    .map(LateStep::Message),
            };
            match done {
                Ok(step) => {
                    list.queued = Some((text, step));
                    return Ok(list);
                }
                Err(SdkError::Outcome(Outcome::PolicyDenied | Outcome::NotAdmitted)) => {
                    list.refused.push(text);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(list)
    }
}

fn queue(ctx: &mut Ctx<'_>, space: SpaceId, said: &Said) -> Result<OutboxId> {
    let thread = space::load(ctx.tx, space)?.main_thread;
    let body = rtk_codec::to_vec(said)?;
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body,
            }),
        ),
    )
}
