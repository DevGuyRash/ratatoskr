//! Ordinary join consent for an agreed successor (PRD §§4.3, 7.7, 18.4).
//! Policy issuance, invitation and KeyPackage creation are separate durable
//! transactions. None activates a space or permits a different sequencer.
use super::{ARCHIVE, Archive, Plan, prepared, rules};
use crate::{
    AuthoritySnapshot, Endpoint, Invitation, JoinDecision, JoinOffer, PolicyStatement,
    RecoveryMembership, Result, RoleEdit, RoleMutation, SpacePolicy,
    endpoint::Ctx,
    space::{self, ProposedSpace},
};
use rtk_proto::{ConsentDecision, Signed};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PLANNED: &str = "succession-planned";
const ANSWERED: &str = "succession-answered";

#[derive(Serialize, Deserialize)]
struct Opening {
    planned: ProposedSpace,
    letters: BTreeMap<PrincipalId, Signed<Invitation>>,
}

/// The archive binds the principal and the device that actually agreed.
/// Other devices of that person need their own ordinary admission later.
fn agreed_device(ctx: &Ctx<'_>, id: SpaceId, principal: PrincipalId) -> Result<DeviceId> {
    let saved: Archive = ctx
        .tx
        .get(ARCHIVE, id.as_bytes())?
        .ok_or(Outcome::NotAdmitted)?;
    saved
        .agreements
        .into_iter()
        .find(|a| a.statement.principal == principal)
        .map(|a| a.statement.device)
        .ok_or(Outcome::NotAdmitted.into())
}

struct Initial {
    policy: SpacePolicy,
    group: rtk_mls::GroupPolicy,
    roles: BTreeMap<String, RoleEdit>,
    authority: BTreeMap<PrincipalId, AuthoritySnapshot>,
}

/// Both parties construct the same unsigned statements. No source-space
/// signature is accepted on a role or grant in the new namespace.
fn starting(
    ctx: &Ctx<'_>,
    plan: &Plan,
    device: DeviceId,
    root: rtk_policy::CapabilityRoot,
    at: Timestamp,
) -> Result<Initial> {
    let source = plan.statement.space;
    let mut rules = rules::derive(ctx, source, &plan.members)?;
    if rules.digest()? != plan.rules || root == space::load(ctx.tx, source)?.policy.capability_root
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let mut policy = rules.base;
    let creator = policy.creator;
    if !plan.members.contains(&creator) || device != agreed_device(ctx, plan.destination, creator)?
    {
        return Err(Outcome::NotAdmitted.into());
    }
    policy.capability_root = root;
    policy.rights.retain(|p, _| *p == creator);
    policy.recovery = Some(RecoveryMembership {
        source,
        checkpoint: plan.statement.anchor.seq,
        excluded: rules.barred,
        participants: plan.members.clone(),
        evidence: plan.statement.anchor.hash,
    });
    if rules.reporting_off {
        policy.reporting = Some(crate::ReportingPolicy {
            space: plan.destination,
            recipient: None,
        });
    }
    for edit in rules.roles.values_mut() {
        edit.space = plan.destination;
        edit.editor = creator;
        edit.issuer = device;
        edit.issued_at = at;
        edit.version = Generation(1);
        edit.authority_generation = Generation(1);
        edit.mutation = RoleMutation::Create;
        edit.reason = format!(
            "Agreed recovery from {source} at position {}",
            plan.statement.anchor.seq.0
        );
    }
    if !rules.limits.is_empty() {
        policy.generation = Generation(2);
    }
    let authority = rules
        .limits
        .into_iter()
        .map(|(principal, rules)| {
            (
                principal,
                AuthoritySnapshot {
                    space: plan.destination,
                    principal,
                    issuer: device,
                    generation: Generation(2),
                    at,
                    rules,
                },
            )
        })
        .collect();
    Ok(Initial {
        policy,
        group: rules.group,
        roles: rules.roles,
        authority,
    })
}

fn opening(ctx: &mut Ctx<'_>, plan: &Plan) -> Result<Opening> {
    let destination = plan.destination;
    let (root, issuer) = space::fresh_issuer(ctx, destination)?;
    let first = starting(ctx, plan, ctx.inner.device, root, ctx.now)?;
    let mut policy = first.policy;
    for (role, edit) in first.roles {
        policy
            .roles
            .insert(role, Signed::sign(edit, ctx.inner.keys().signing())?);
    }
    for (p, revision) in first.authority {
        policy
            .authority
            .insert(p, Signed::sign(revision, ctx.inner.keys().signing())?);
    }
    space::require_creator_floor(ctx, &policy)?;
    let statement = Signed::sign(
        PolicyStatement {
            generation: policy.generation,
            space: destination,
            creator_device: ctx.inner.device,
            digest: space::policy_digest(&policy)?,
        },
        ctx.inner.keys().signing(),
    )?;
    space::verify_policy(ctx, destination, &policy, &statement)?;
    Ok(Opening {
        planned: ProposedSpace {
            space: destination,
            main_thread: ThreadId::from_bytes(ctx.random()),
            policy,
            group: first.group,
            issuer,
            statement,
        },
        letters: BTreeMap::new(),
    })
}

/// Only a specifically checked, saved invitation can name the new local
/// service. This does not add a partner or trust that server in other spaces.
pub(crate) fn invited(ctx: &Ctx<'_>, invitation: &Invitation) -> Result<bool> {
    if !ctx.tx.exists(ARCHIVE, invitation.space.as_bytes())? {
        return Ok(false);
    }
    if ctx
        .tx
        .get::<Invitation>(ANSWERED, invitation.space.as_bytes())?
        .as_ref()
        != Some(invitation)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(true)
}

fn check_letter(ctx: &Ctx<'_>, plan: &Plan, letter: &Invitation) -> Result<()> {
    let me = ctx.principal()?;
    if letter.invitee != me
        || letter.inviter == me
        || letter.space != plan.destination
        || letter.sequencer != Some(plan.statement.new_broker)
        || letter.inviter_device != letter.policy_statement.statement.creator_device
        || letter.policy_statement.statement.generation != letter.policy.generation
        || letter.broker_generation != Some(letter.policy.generation)
        || letter.join_intent.is_some()
        || letter.link.is_some()
        || letter.note.is_some()
        || letter.label_snapshot != crate::LabelStateSnapshot::default()
        || !letter.revoked_grants.is_empty()
        || agreed_device(ctx, plan.destination, me)? != ctx.inner.device
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let mut received = letter.policy.clone();
    let roles = std::mem::take(&mut received.roles);
    let limits = std::mem::take(&mut received.authority);
    let at = roles
        .values()
        .next()
        .map(|r| r.statement.issued_at)
        .or_else(|| limits.values().next().map(|r| r.statement.at))
        .unwrap_or(ctx.now);
    if at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW) {
        return Err(Outcome::HeaderMismatch.into());
    }
    let mut expected = starting(
        ctx,
        plan,
        letter.inviter_device,
        received.capability_root,
        at,
    )?;
    let rights = space::expected_rights(&expected.policy, me);
    expected.policy.rights.insert(me, rights);
    if received != expected.policy
        || received.creator != letter.inviter
        || letter.group != expected.group
        || roles.len() != expected.roles.len()
        || limits.len() != expected.authority.len()
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let key = crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        letter.inviter,
        letter.inviter_device,
    )?;
    for (name, signed) in roles {
        if Some(signed.verify(&key)?) != expected.roles.get(&name) {
            return Err(Outcome::HeaderMismatch.into());
        }
    }
    for (p, signed) in limits {
        if Some(signed.verify(&key)?) != expected.authority.get(&p) {
            return Err(Outcome::HeaderMismatch.into());
        }
    }
    Ok(())
}

impl Endpoint {
    /// Issue the ordinary invitations only after this device checked all
    /// individual agreements. A late renewal retains the root and thread.
    pub async fn fresh_invitations(
        &self,
        destination: SpaceId,
    ) -> Result<Vec<(PrincipalId, Signed<Invitation>)>> {
        self.run_changed(move |ctx| {
            let plan = prepared(ctx, destination)?.ok_or(Outcome::NotFound)?;
            let me = ctx.principal()?;
            let source = space::load(ctx.tx, plan.statement.space)?;
            if me != source.policy.creator || !source.policy.exercises(me, "invite", ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::identity_journal::require_high_risk(ctx)?;
            let key = destination.as_bytes();
            let mut saved = match ctx.tx.get::<Opening>(PLANNED, key)? {
                Some(saved) => saved,
                None => opening(ctx, &plan)?,
            };
            if !saved.planned.policy.exercises(me, "invite", ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            for &p in &plan.members {
                if p == me
                    || saved
                        .letters
                        .get(&p)
                        .is_some_and(|letter| letter.statement.expires > ctx.now)
                {
                    continue;
                }
                let letter = space::invite_planned_on(
                    ctx,
                    &saved.planned,
                    p,
                    None,
                    plan.statement.new_broker,
                )?;
                saved.letters.insert(p, letter);
            }
            ctx.tx.put(PLANNED, key, &saved)?;
            Ok(saved.letters.into_iter().collect())
        })
        .await
    }

    /// Produce a normal fresh KeyPackage and consent on the device that
    /// signed the agreement. A current consent denial overrides the ceremony.
    pub async fn consent_fresh(&self, invitation: Signed<Invitation>) -> Result<JoinOffer> {
        self.run_changed(move |ctx| {
            let letter = &invitation.statement;
            let destination = letter.space;
            let plan = prepared(ctx, destination)?.ok_or(Outcome::NotAdmitted)?;
            check_letter(ctx, &plan, letter)?;
            if let Some(prior) = ctx.tx.get::<Invitation>(ANSWERED, destination.as_bytes())?
                && (prior.main_thread != letter.main_thread
                    || prior.policy != letter.policy
                    || prior.inviter_device != letter.inviter_device
                    || prior.expires > letter.expires)
            {
                return Err(Outcome::CasConflict.into());
            }
            ctx.tx.put(ANSWERED, destination.as_bytes(), letter)?;
            space::verify_invitation(ctx, &invitation)?;
            crate::withdrawal::require_mandatory(ctx.tx)?;
            crate::withdrawal::require_usable(ctx.tx, &letter.group.required)?;
            let (decision, _) = space::admission_consent(ctx, letter)?;
            if decision == ConsentDecision::Deny {
                return Err(Outcome::DeclinedByRecipientPolicy.into());
            }
            // A standing offer can be returned unchanged. Do not let an
            // automatic renewal turn expired approval into fresh consent.
            let digest = space::invitation_digest(&invitation)?;
            if space::still_consents(ctx, &digest)?
                && let Some(offer) = space::standing_offer(ctx, &digest)?
            {
                return Ok(offer);
            }
            let confirmed = super::current_agreement(ctx, &plan)?.is_some();
            if decision == ConsentDecision::Ask && !confirmed {
                return Err(Outcome::CeremonyRequired.into());
            }
            match space::join_offer(ctx, invitation, confirmed)? {
                JoinDecision::Offer(offer) => Ok(*offer),
                _ => Err(Outcome::DeclinedByRecipientPolicy.into()),
            }
        })
        .await
    }
}
