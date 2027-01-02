//! A change that nobody had seen when the members went on without their old server's stores (PRD
//! §18.4). The quorum waits for nobody, so somebody who was away can still come with one. What it
//! takes away is taken in the new space too, by the ordinary governed changes of whoever may make
//! them. What it gives stays dropped.
use super::{
    fresh, lost,
    past::{self, Change, Later, Settings, Taking},
};
use crate::{
    AndonScope, AuthorityRules, Endpoint, OutboxId, Result, RoleMutation, RoleWrite, SdkError,
    endpoint::Ctx, space, space_management::PolicyChange,
};
use rtk_broker::succession::fresh::{Assembly as Archive, LaterChange, LaterChanges};
use rtk_proto::{AndonControl, Signed};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, RetentionClass, SpaceId};
use std::collections::BTreeSet;

/// What was brought to a space after its opening.
const LATE: &str = "succession-late-changes";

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

/// The changes in `account` that the members of `space` did not know when they agreed.
fn unknown(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    account: Signed<LaterChanges>,
) -> Result<Vec<(Later, BTreeSet<PrincipalId>)>> {
    let active = fresh::live(ctx.tx, space)?.ok_or(Outcome::NotFound)?;
    let at = active.plan.statement.anchor.seq;
    let saved: Archive = ctx
        .tx
        .get(fresh::ARCHIVE, space.as_bytes())?
        .ok_or(Outcome::NotFound)?;
    let offer = &saved.certificate.offer.statement;
    let agreed = fresh::agreed_later(offer, &saved.certificate.ballots, at)?
        .ok_or(Outcome::CapabilityAbsent)?;
    let devices = offer.lost.as_ref().ok_or(Outcome::Fenced)?.devices();
    let mut found = past::known(offer, &devices, &[account], at)?;
    found.retain(|(later, _)| !agreed.contains(later));
    Ok(found)
}

/// What is still to be taken in `space`, compared with its rules as they are now.
fn missing(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<(Later, String, Act)>> {
    let Some(late) = ctx.tx.get::<Vec<Later>>(LATE, space.as_bytes())? else {
        return Ok(Vec::new());
    };
    let saved: Archive = ctx
        .tx
        .get(fresh::ARCHIVE, space.as_bytes())?
        .ok_or(Outcome::NotFound)?;
    let lost = saved
        .certificate
        .offer
        .statement
        .lost
        .as_ref()
        .ok_or(Outcome::Fenced)?;
    let old = lost.devices();
    let record = space::load(ctx.tx, space)?;
    let policy = &record.policy;
    let roster = space::shown_roster(ctx, space)?;
    let mut acts = Vec::new();
    for later in &late {
        let Change::Taken(taking) = &later.change else {
            continue;
        };
        let text = past::describe(taking, &old);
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
        let found = match &**taking {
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
                            .then(|| {
                                RetentionClass::new(next.retention_floor, next.retention_ceiling)
                            })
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
        };
        acts.extend(
            found
                .into_iter()
                .map(|act| (later.clone(), text.clone(), act)),
        );
    }
    Ok(acts)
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
    /// What somebody who was away knows of changes after the agreed position. Only that device's
    /// signature stands behind the list, so a person reads it before it counts. With `accept`
    /// deletion times count here at once and [`Self::take_late`] has the rest to do.
    pub async fn learn_late(
        &self,
        space: SpaceId,
        account: Signed<LaterChanges>,
        accept: bool,
    ) -> Result<Vec<LaterChange>> {
        self.run_changed(move |ctx| {
            let found = unknown(ctx, space, account)?;
            let active = fresh::live(ctx.tx, space)?.ok_or(Outcome::NotFound)?;
            let saved: Archive = ctx
                .tx
                .get(fresh::ARCHIVE, space.as_bytes())?
                .ok_or(Outcome::NotFound)?;
            let offer = &saved.certificate.offer.statement;
            let devices = offer.lost.as_ref().ok_or(Outcome::Fenced)?.devices();
            let shown = past::shown(&found, &devices);
            if !accept {
                return Ok(shown);
            }
            let mut held = ctx
                .tx
                .get::<Vec<Later>>(LATE, space.as_bytes())?
                .unwrap_or_default();
            for (later, _) in found {
                if !held.contains(&later) {
                    held.push(later);
                }
            }
            let source = active.plan.statement.space;
            lost::apply_deadlines(ctx, source, &past::deadlines(&held))?;
            ctx.tx.put(LATE, space.as_bytes(), &held)?;
            Ok(shown)
        })
        .await
    }

    /// Queue the next restriction that the new space does not have yet and this device may make.
    /// Ask again once it is accepted: each call compares with the rules of that moment.
    pub async fn take_late(&self, space: SpaceId) -> Result<LateList> {
        let mut list = LateList::default();
        let mut open: Vec<Later> = Vec::new();
        for (later, text, act) in self.run(move |ctx| missing(ctx, space)).await? {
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
                    if !open.contains(&later) {
                        open.push(later);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // What is done stays done only once. Somebody who is admitted again later is not removed
        // again because of it.
        self.run_changed(move |ctx| ctx.tx.put(LATE, space.as_bytes(), &open))
            .await?;
        Ok(list)
    }
}
