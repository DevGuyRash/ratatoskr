//! Ordinary join consent for an agreed successor (PRD §§4.3, 7.7, 18.4).
//! Policy issuance, invitation and KeyPackage creation are separate durable
//! transactions. Only the appointed server’s receipt enables activation.
use super::super::{late, past};
use super::{ARCHIVE, Archive, Plan, prepared, rules};
use crate::{
    AuthoritySnapshot, Endpoint, Invitation, JoinDecision, JoinOffer, PolicyStatement,
    RecoveryMembership, Result, RoleEdit, RoleMutation, SpacePolicy,
    endpoint::Ctx,
    space::{self, ProposedSpace},
};
use rtk_proto::{ConsentDecision, Signed};
use rtk_types::{
    DeviceId, Generation, HasOutcome, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp,
};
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
pub(in crate::succession) fn agreed_device(
    ctx: &Ctx<'_>,
    id: SpaceId,
    principal: PrincipalId,
) -> Result<DeviceId> {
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

/// A group with no prior epoch cannot yet supply a live startup comparison.
/// Only the verified appointment can authorize creating a KeyPackage or
/// starting this exact group. Subsequent transactions need live comparison.
fn authorize_start(ctx: &mut Ctx<'_>, dest: SpaceId, saved: &Archive) -> Result<()> {
    if space::find(ctx.tx, dest)?.is_some()
        || crate::verification::last_epoch(ctx.tx, dest)?.is_some()
    {
        return Err(Outcome::Fenced.into());
    }
    super::ballot_ready(ctx, &saved.certificate.offer.statement)?;
    ctx.recovery_start = Some(dest);
    Ok(())
}

/// The agreed changes from after the common history, where the old server left no stores.
fn later(ctx: &Ctx<'_>, plan: &Plan) -> Result<Option<Vec<past::Later>>> {
    let saved: Archive = ctx
        .tx
        .get(ARCHIVE, plan.destination.as_bytes())?
        .ok_or(Outcome::NotAdmitted)?;
    let certificate = &saved.certificate;
    super::agreed_later(
        &certificate.offer.statement,
        &certificate.ballots,
        plan.statement.anchor.seq,
    )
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
    let at_agreed = plan.statement.anchor.seq;
    let later = later(ctx, plan)?;
    let mut rules = rules::derive(ctx, source, at_agreed, &plan.members, later.as_deref())?;
    if rules.digest()? != plan.rules || root == space::load(ctx.tx, source)?.policy.capability_root
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let mut policy = rules.base;
    let organizer = plan.organizer;
    if device != agreed_device(ctx, plan.destination, organizer)? {
        return Err(Outcome::NotAdmitted.into());
    }
    policy.capability_root = root;
    policy.rights.retain(|p, _| *p == organizer);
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
        edit.editor = organizer;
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
    pin_limits(ctx, destination, &policy)?;
    space::verify_policy(ctx, destination, &policy, &statement)?;
    Ok(Opening {
        planned: ProposedSpace {
            org_template: None,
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
    // Two people can share a device number.
    if (ctx.principal()?, ctx.inner.device) == (invitation.inviter, invitation.inviter_device) {
        return handover(ctx, invitation);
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

/// The partner whose space the group `dest` goes on from, with the server that the group was opened
/// at. `None` where the own server ordered the space before.
pub(crate) fn opened_with(
    ctx: &Ctx<'_>,
    dest: SpaceId,
) -> Result<Option<crate::sequencer::Partner>> {
    let saved: Archive = ctx
        .tx
        .get(ARCHIVE, dest.as_bytes())?
        .ok_or(Outcome::NotAdmitted)?;
    let proposal = saved.certificate.offer.statement.proposal;
    let Some(partner) = crate::sequencer::partner(ctx.tx, proposal.space)? else {
        return Ok(None);
    };
    let key = crate::server_keys::newest(ctx.tx, proposal.successor)?;
    Ok(Some(crate::sequencer::Partner { key, ..partner }))
}

/// Whether the group `dest` was opened by a server that had none of the old one's stores.
pub(crate) fn began_anew(ctx: &Ctx<'_>, dest: SpaceId) -> Result<bool> {
    let saved = ctx.tx.get::<Archive>(ARCHIVE, dest.as_bytes())?;
    Ok(saved.is_some_and(|saved| saved.certificate.offer.statement.lost.is_some()))
}

/// The key of the server that vouches for the people of `person`'s org: the own home, or the one the
/// installed list names for a partner.
fn home_of(ctx: &Ctx<'_>, person: PrincipalId) -> Result<rtk_crypto::VerifyingKey> {
    let org = crate::facts::load(ctx.tx, person)?
        .ok_or(Outcome::PolicyInputStale)?
        .credential
        .statement
        .org;
    if ctx.identity()?.credential.statement.org == org {
        return Ok(ctx.inner.trust.broker);
    }
    let listed = crate::partner::find(ctx.tx, org)?.ok_or(Outcome::NotAdmitted)?;
    crate::server_keys::newest(ctx.tx, listed.broker.broker)
}

fn check_letter(ctx: &Ctx<'_>, plan: &Plan, letter: &Invitation) -> Result<()> {
    let me = ctx.principal()?;
    if letter.invitee != me
        || letter.inviter == me
        || letter.space != plan.destination
        || letter.sequencer != Some(plan.statement.new_broker)
        || letter.inviter_device != letter.policy_statement.statement.creator_device
        || letter.policy_statement.statement.generation != letter.policy.generation
        || letter.broker_generation != Some(Generation(1))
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
        || plan.organizer != letter.inviter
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
            if me != plan.organizer || agreed_device(ctx, destination, me)? != ctx.inner.device {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::identity_journal::require_high_risk(ctx)?;
            let key = destination.as_bytes();
            let mut saved = match ctx.tx.get::<Opening>(PLANNED, key)? {
                Some(saved) => saved,
                None => opening(ctx, &plan)?,
            };
            let active = live(ctx.tx, destination)?.is_some();
            for &p in &plan.members {
                if active
                    && (!agreed_add(ctx.tx, destination, ctx.inner.device, p, None)?
                        || late::barred(ctx, destination, p, agreed_device(ctx, destination, p)?)?)
                {
                    saved.letters.remove(&p);
                    continue;
                }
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
                    // Everybody agreed to this very space. No other proposal takes its place.
                    false,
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
            if live(ctx.tx, letter.space)?.is_some() {
                return Err(Outcome::NotAdmitted.into());
            }
            let destination = letter.space;
            let plan = prepared(ctx, destination)?.ok_or(Outcome::NotAdmitted)?;
            check_letter(ctx, &plan, letter)?;
            if let Some(receipt) = super::renewal(ctx.tx, destination)?
                && receipt.statement.opening.statement.binding
                    != binding(&letter.policy, &letter.group, letter.main_thread)?
            {
                return Err(Outcome::HeaderMismatch.into());
            }
            if let Some(prior) = ctx.tx.get::<Invitation>(ANSWERED, destination.as_bytes())?
                && (prior.main_thread != letter.main_thread
                    || prior.policy != letter.policy
                    || prior.inviter_device != letter.inviter_device
                    || prior.expires > letter.expires)
            {
                return Err(Outcome::CasConflict.into());
            }
            pin_limits(ctx, destination, &letter.policy)?;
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
            let saved: Archive = ctx
                .tx
                .get(ARCHIVE, destination.as_bytes())?
                .ok_or(Outcome::NotAdmitted)?;
            authorize_start(ctx, destination, &saved)?;
            match space::join_offer(ctx, invitation, confirmed)? {
                JoinDecision::Offer(offer) => Ok(*offer),
                _ => Err(Outcome::DeclinedByRecipientPolicy.into()),
            }
        })
        .await
    }
}

/// Cross the operator boundary without sending the private group policy.
/// The returned commitment can be checked from any member's invitation.
fn binding(
    policy: &SpacePolicy,
    group: &rtk_mls::GroupPolicy,
    thread: ThreadId,
) -> Result<[u8; 32]> {
    let mut common = policy.clone();
    common.rights.clear();
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.succession.group/1",
        &(common, group, thread),
    )?)
}

impl Endpoint {
    /// Authorize one exact opening at the sequencer named by the quorum.
    pub async fn fresh_opening(
        &self,
        destination: SpaceId,
    ) -> Result<Signed<rtk_broker::succession::fresh::Opening>> {
        self.run(move |ctx| {
            let plan = prepared(ctx, destination)?.ok_or(Outcome::NotAdmitted)?;
            if ctx.principal()? != plan.organizer
                || agreed_device(ctx, destination, plan.organizer)? != ctx.inner.device
            {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::identity_journal::require_high_risk(ctx)?;
            let saved: Opening = ctx
                .tx
                .get(PLANNED, destination.as_bytes())?
                .ok_or(Outcome::NotFound)?;
            let group = &saved.planned;
            let statement = rtk_broker::succession::fresh::Opening {
                home: super::require_home(ctx, &plan)?,
                source: plan.statement.space,
                device: ctx.inner.device,
                agreement: super::agreement_id(&plan)?,
                binding: binding(&group.policy, &group.group, group.main_thread)?,
            };
            Ok(Signed::sign(statement, ctx.inner.keys().signing())?)
        })
        .await
    }
}

use super::{ACTIVE, Active, RETIRED, live};
use rtk_broker::succession::fresh::Receipt;

/// A member can check the final decision before receiving the Welcome.
/// Renewal and activation must agree about who decided, and when.
pub(super) fn decision(ctx: &mut Ctx<'_>, receipt: &Signed<Receipt>) -> Result<(Plan, Archive)> {
    let dest = receipt.statement.destination;
    let saved: Archive = ctx
        .tx
        .get(ARCHIVE, dest.as_bytes())?
        .ok_or(Outcome::NotAdmitted)?;
    let named = saved.certificate.offer.statement.proposal.successor;
    let installed = &receipt.statement.installed;
    rtk_broker::succession::Installed::verify(installed).map_err(super::refused)?;
    let installed = &installed.statement;
    let ready = receipt.verify(&installed.2)?;
    // The transfer already happened. Only quorum eligibility is historical.
    // Today's membership, consent and effective rights still apply.
    let plan = super::participant(ctx, &saved.certificate, Some(ready.at))?;
    if (&installed.0, installed.1, installed.voted_key()) != (&plan.statement, ready.at, named) {
        return Err(Outcome::Fenced.into());
    }
    crate::server_keys::take_appointed(ctx.tx, installed.changes())?;
    let source = plan.statement.space;
    let device = agreed_device(ctx, dest, plan.organizer)?;
    let issuer =
        crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, plan.organizer, device)?;
    let opening = ready.opening.verify(&issuer)?;
    opening
        .check_home(
            &super::super::lost::home_key(
                ctx,
                &plan,
                &saved.certificate,
                &opening.home,
                home_of(ctx, plan.organizer)?,
            )?,
            ready.at,
        )
        .map_err(super::refused)?;
    if super::renewal(ctx.tx, dest)?.is_some_and(|prior| &prior != receipt)
        || plan.destination != dest
        || ready.generation != plan.statement.generation
        || ready.at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
        || opening.source != source
        || opening.device != device
        || opening.agreement != super::agreement_id(&plan)?
        || ctx.tx.exists(RETIRED, source.as_bytes())?
    {
        return Err(Outcome::Fenced.into());
    }
    if agreed_device(ctx, dest, ctx.principal()?)? != ctx.inner.device {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok((plan, saved))
}

/// The previous source and destination are changed together in a single
/// endpoint transaction, including the routing decision. A saved receipt
/// is the retry result even if roles have expired in the meantime.
fn activate(
    ctx: &mut Ctx<'_>,
    receipt: Signed<Receipt>,
    welcome: Option<crate::Welcome>,
) -> Result<SpaceId> {
    let received = welcome
        .as_ref()
        .map(|w| rtk_proto::tagged_digest("ratatoskr.succession.welcome/1", w))
        .transpose()?;
    let dest = receipt.statement.destination;
    if let Some(active) = live(ctx.tx, dest)? {
        if active.receipt != receipt || active.welcome != received {
            return Err(Outcome::CasConflict.into());
        }
        return Ok(dest);
    }
    let (plan, saved) = decision(ctx, &receipt)?;
    // First what the others know to be deleted, then anything of the new conversation.
    super::super::lost::apply_deletions(
        ctx,
        &saved.certificate.offer.statement,
        saved.agreements.iter().flat_map(|a| &a.statement.deletions),
    )?;
    let key = saved.certificate.offer.statement.proposal.successor;
    let source = plan.statement.space;
    let ready = &receipt.statement;
    let opening = &ready.opening.statement;
    let device = opening.device;
    let opened = welcome.as_ref().map(|w| w.invitation.statement.clone());
    let group = if let Some(w) = &welcome {
        let letter = &w.invitation.statement;
        if letter.space != dest
            || !invited(ctx, letter)?
            || letter.invitee != ctx.principal()?
            || letter.inviter_device != device
            || letter.inviter != plan.organizer
            || binding(&letter.policy, &letter.group, letter.main_thread)? != opening.binding
        {
            return Err(Outcome::NotAdmitted.into());
        }
        None
    } else {
        if ctx.principal()? != plan.organizer || device != ctx.inner.device {
            return Err(Outcome::NotAdmitted.into());
        }
        let saved: Opening = ctx
            .tx
            .get(PLANNED, dest.as_bytes())?
            .ok_or(Outcome::NotFound)?;
        let group = saved.planned;
        if binding(&group.policy, &group.group, group.main_thread)? != opening.binding {
            return Err(Outcome::HeaderMismatch.into());
        }
        Some(group)
    };
    authorize_start(ctx, dest, &saved)?;
    let mut pending = rtk_broker::succession::Devices::new();
    let previous = space::shown_roster(ctx, source)?;
    for cert in &previous {
        if cert.principal != plan.organizer
            && saved.agreements.iter().any(|a| {
                a.statement.principal == cert.principal && a.statement.device == cert.device
            })
        {
            pending.insert(
                super::person_device(cert),
                (cert.principal, cert.device_key),
            );
        }
    }
    if pending.len() + 1 != plan.members.len() {
        return Err(Outcome::NotAdmitted.into());
    }
    ctx.tx.put(
        PENDING,
        dest.as_bytes(),
        &Admissions {
            organizer: device,
            pending,
        },
    )?;
    let later = later(ctx, &plan)?;
    let policy = match &saved.certificate.offer.statement.lost {
        // The operator opened it from these rules. Everybody checked them against the own copy.
        Some(lost) => lost.policy.clone(),
        None => ctx
            .tx
            .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, source.as_bytes())?
            .ok_or(Outcome::PolicyInputStale)?,
    };
    let header = plan
        .initial_header(&policy, &ready.remaining)
        .map_err(super::refused)?;
    // The signed opening and checked inspection authorize discarding
    // this device's pending commit before disabling the source MLS group.
    ctx.recovery_start = Some(source);
    crate::outbox::retire_sends(ctx, source)?;
    ctx.recovery_start = Some(dest);
    let held = match &later {
        Some(later) => {
            super::super::lost::apply_deadlines(ctx, source, &past::deadlines(later))?;
            let at = plan.statement.anchor.seq;
            rules::derive(ctx, source, at, &plan.members, Some(later))?.andons
        }
        None => crate::andon::held(ctx.tx, source)?,
    };
    ctx.tx.put(
        ACTIVE,
        dest.as_bytes(),
        &Active {
            plan,
            key,
            receipt,
            welcome: received,
        },
    )?;
    crate::burn_sync::retire(ctx.tx, source)?;
    ctx.tx.put(RETIRED, source.as_bytes(), &dest)?;
    crate::space_close::finish(ctx, source)?;
    rtk_env::failpoint!("succession.endpoint_closed").map_err(|_| Outcome::Fenced)?;
    ctx.tx
        .put(crate::join::BROKER_POLICY, dest.as_bytes(), &header)?;
    match (group, welcome) {
        (Some(group), None) => {
            let sealed = group.policy.generation;
            crate::sequencer::joined(ctx, dest, opened_with(ctx, dest)?)?;
            space::materialize(ctx, group)?;
            crate::andon::replace(ctx.tx, dest, &held)?;
            space::begin_broker_generation(ctx.tx, dest, header.generation, sealed)?;
            ctx.tx
                .put(crate::native_broker::PUBLISHED_SPACE, dest.as_bytes(), &())?;
        }
        (None, Some(w)) => {
            space::accept_welcome(ctx, w).map_err(|e| at_step(e,
                "The Welcome did not pass the ordinary membership checks. Check current consent on the device that answered the invitation and ask the organizer for the Welcome for that exact answer."))?;
            // The Welcome includes a post-Add state as well as the invitation.
            // Neither can substitute a different policy or an unagreed device.
            let group = space::load(ctx.tx, dest)?;
            let members = space::shown_roster(ctx, dest)?;
            // The members there can have changed their rules, renewed a key or let somebody in
            // since the opening, by the ordinary signed changes that were checked just now. What
            // no change of theirs can reach is as everybody agreed to it.
            let opened = opened.ok_or(Outcome::Malformed)?;
            if (
                group.main_thread,
                group.policy.creator,
                &group.policy.capability_root,
                &group.policy.recovery,
            ) != (
                opened.main_thread,
                opened.policy.creator,
                &opened.policy.capability_root,
                &opened.policy.recovery,
            ) || !members
                .iter()
                .any(|c| c.device_key == ctx.inner.keys().verifying_key())
            {
                return Err(Outcome::NotAdmitted.into());
            }
            consume(ctx.tx, dest, &members)?;
            // Nobody signs that a stop was lifted. This device goes on keeping to one that was
            // agreed at the cut until another member confirms the state without it.
            let now = crate::andon::held(ctx.tx, dest)?;
            let mut stops = held;
            stops.retain(|scope, stop| {
                let current = now.get(scope).copied().unwrap_or_default();
                (stop.pause_dispatch && !current.pause_dispatch)
                    || (stop.stop_execution && !current.stop_execution)
            });
            crate::andon::keep(ctx.tx, dest, &stops)?;
        }
        _ => return Err(Outcome::Malformed.into()),
    }
    rtk_env::failpoint!("succession.endpoint_opened").map_err(|_| Outcome::Fenced)?;
    ctx.next_generation()?;
    Ok(dest)
}

impl Endpoint {
    pub async fn activate_fresh(&self, receipt: Signed<Receipt>) -> Result<SpaceId> {
        self.check_installation(receipt.statement.installed.clone())
            .await?;
        let dest = self
            .run_changed(move |ctx| activate(ctx, receipt, None))
            .await?;
        self.inner.route_change.send_replace(());
        rtk_env::failpoint!("succession.endpoint_saved").map_err(|_| Outcome::Fenced)?;
        Ok(dest)
    }
}

const PENDING: &str = "succession-admissions";
const LIMITS: &str = "succession-authority";

/// Pin only the exact initial revisions derived from the checked archive.
/// Subsequent revisions still require the logical creator's signature.
fn pin_limits(ctx: &Ctx<'_>, space: SpaceId, policy: &SpacePolicy) -> Result<()> {
    for (person, revision) in &policy.authority {
        let key = [space.as_bytes().as_slice(), person.as_bytes()].concat();
        ctx.tx.put(LIMITS, &key, revision)?;
    }
    Ok(())
}

pub(crate) fn agreed_snapshot(
    ctx: &Ctx<'_>,
    space: SpaceId,
    revision: &Signed<AuthoritySnapshot>,
) -> Result<bool> {
    let key = [
        space.as_bytes().as_slice(),
        revision.statement.principal.as_bytes(),
    ]
    .concat();
    Ok(ctx
        .tx
        .get::<Signed<AuthoritySnapshot>>(LIMITS, &key)?
        .as_ref()
        == Some(revision))
}

#[derive(Serialize, Deserialize)]
struct Admissions {
    organizer: DeviceId,
    pending: rtk_broker::succession::Devices,
}

/// A quorum permission is for a particular Add. It is never returned by
/// the space rights API, used for ordinary invitations or transferable.
pub(crate) fn agreed_add(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    issuer: DeviceId,
    person: PrincipalId,
    cert: Option<&rtk_proto::DeviceCertificate>,
) -> Result<bool> {
    let Some(list) = tx.get::<Admissions>(PENDING, space.as_bytes())? else {
        return Ok(false);
    };
    Ok(list.organizer == issuer
        && match cert {
            Some(c) => {
                c.principal == person
                    && list.pending.get(&super::person_device(c)) == Some(&(person, c.device_key))
            }
            None => list.pending.values().any(|(p, _)| *p == person),
        })
}

/// Whether an agreed device of `person` has yet to come in.
pub(crate) fn awaits(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    person: PrincipalId,
) -> Result<bool> {
    Ok(tx
        .get::<Admissions>(PENDING, space.as_bytes())?
        .is_some_and(|list| list.pending.values().any(|(p, _)| *p == person)))
}

/// Never recreate a consumed permission on removal.
pub(crate) fn consume(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    admitted: &[rtk_proto::DeviceCertificate],
) -> Result<()> {
    if let Some(mut list) = tx.get::<Admissions>(PENDING, space.as_bytes())? {
        for cert in admitted {
            list.pending.remove(&super::person_device(cert));
        }
        tx.put(PENDING, space.as_bytes(), &list)?;
    }
    Ok(())
}

/// The old broker cannot vouch for this Welcome. Its replacement and the
/// organizer both signed the commitment checked on entry.
pub(crate) fn handover(ctx: &Ctx<'_>, invitation: &Invitation) -> Result<bool> {
    let Some(active) = live(ctx.tx, invitation.space)? else {
        return Ok(false);
    };
    let opened = &active.receipt.statement.opening.statement;
    if invitation.inviter != active.plan.organizer
        || invitation.inviter_device != opened.device
        || !active.plan.members.contains(&invitation.invitee)
        || invitation.sequencer != Some(active.plan.statement.new_broker)
        || binding(
            &invitation.policy,
            &invitation.group,
            invitation.main_thread,
        )? != opened.binding
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(true)
}

fn at_step(error: crate::SdkError, reason: &'static str) -> crate::SdkError {
    if matches!(
        error.outcome(),
        Outcome::DecryptFailed | Outcome::EpochStale
    ) {
        return crate::SdkError::RecoveryStep {
            outcome: error.outcome(),
            reason: "The membership message failed its group or time checks. Check both device clocks and the current group epoch. Ask the organizer for the invitation or Welcome for this device’s own answer.",
        };
    }
    let outcome = error.outcome();
    if error.explanation().is_none()
        && matches!(
            outcome,
            Outcome::PolicyInputStale
                | Outcome::NotAdmitted
                | Outcome::TargetUnavailable
                | Outcome::TimedOut
                | Outcome::JournalUnavailable
                | Outcome::OutcomeUnknown { .. }
        )
    {
        crate::SdkError::RecoveryStep { outcome, reason }
    } else {
        error
    }
}

impl Endpoint {
    /// A lost reply returns the exact Welcome saved by the ordinary native
    /// Add. Never consume the one-time permission for a second commit.
    pub async fn admit_fresh(
        &self,
        client: &crate::BrokerClient,
        offer: JoinOffer,
    ) -> Result<crate::Welcome> {
        let dest = offer.invitation.statement.space;
        let elsewhere = self
            .run(move |ctx| crate::sequencer::through_home(ctx.tx, dest))
            .await?;
        if client.successor_space != (!elsewhere).then_some(dest) {
            return Err(Outcome::Fenced.into());
        }
        let check = offer.clone();
        self.run(move |ctx| {
            let letter = &check.invitation.statement;
            if !handover(ctx, letter)?
                || letter.inviter_device != ctx.inner.device
                || letter.invitee != check.certificate.statement.principal
                || agreed_device(ctx, dest, letter.invitee)? != check.certificate.statement.device
            {
                return Err(Outcome::NotAdmitted.into());
            }
            check.invitation.verify(&ctx.inner.keys().verifying_key())?;
            // Also where the Welcome is ready already: the removal can have come after it.
            let to = &check.certificate.statement;
            late::refuse_barred(ctx, dest, to.principal, to.device)
        })
        .await?;
        let mut pending = self.native_admission(&offer.invitation).await?;
        if let Some(prior) = pending {
            if let Ok(w) = self.welcome(prior).await {
                return Ok(w);
            }
            if matches!(
                self.outbox_status(prior.commit).await?,
                crate::OutboxStatus::Failed(_)
            ) {
                pending = None;
            }
        }
        let admission = match pending {
            Some(p) => p,
            None => {
                let now = self.now();
                if offer.invitation.statement.expires <= now
                    || offer.consent.statement.expiry <= now
                {
                    return Err(crate::SdkError::RecoveryStep {
                        outcome: Outcome::NotAdmitted,
                        reason: "The invitation or join consent has expired. Ask the organizer to repeat invitations and the member to repeat consent. To renew approval after retirement, use the receipt from --open as the certificate for agree.",
                    });
                }
                if self
                    .opening_home_due(dest, offer.certificate.statement.principal)
                    .await?
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                // The daemon remembers a route before the replacement has
                // finished its startup comparison. Never queue a new Add
                // on a connection that has not completed that check.
                if let Err(error) = client.connected(std::time::Duration::from_secs(5)).await {
                    let reason = match &*client.status().borrow() {
                        crate::ClientStatus::Disconnected(Some(
                            Outcome::Fenced | Outcome::PolicyInputStale,
                        )) => {
                            "The replacement and this device could not agree on the saved membership epoch. Ask the operator to check the installed appointment and queued commits before repeating admit."
                        }
                        crate::ClientStatus::Disconnected(Some(Outcome::NotAdmitted)) => {
                            "The replacement does not recognize this device. Ask the operator to check the organizer’s saved certificate and active membership."
                        }
                        crate::ClientStatus::DeliveryHeld { .. }
                        | crate::ClientStatus::SendHeld { .. }
                        | crate::ClientStatus::SessionHeld { .. } => {
                            "The organizer's daemon has stopped its session. Check its local log and resolve the outstanding operation before repeating admit."
                        }
                        _ => {
                            "Ask the operator to start the appointed server at the agreed address. Wait for the organizer to connect and repeat admit with the same offer."
                        }
                    };
                    return Err(at_step(error, reason));
                }
                client.refresh_authority().await.map_err(|e| at_step(e,
                    "The replacement could not confirm its revocation and burn records. Ask its operator to check the appointed group and authority journal, then repeat admit."))?;
                let p = self.admit_native(offer).await.map_err(|e| at_step(e,
                    "The device or its admission proof is no longer current. Ask the home operator to check the member’s directory entry and the organizer’s authority, then repeat admit with the agreed device’s current consent."))?;
                rtk_env::failpoint!("succession.admission_saved")?;
                p
            }
        };
        client.flush();
        self.commit_native_change(client, admission.commit).await.map_err(|e| at_step(e,
            "The replacement has not confirmed the membership commit. Ask its operator to check the active roster and epoch, then repeat admit with the same offer."))?;
        rtk_env::failpoint!("succession.admission_applied")?;
        self.welcome(admission).await
    }

    /// Deliver a Welcome and the operator receipt to the device that gave
    /// consent. The original log closes only if both verify and the MLS join
    /// succeeds in this transaction.
    pub async fn enter_fresh(
        &self,
        receipt: Signed<Receipt>,
        welcome: crate::Welcome,
    ) -> Result<SpaceId> {
        self.check_installation(receipt.statement.installed.clone())
            .await?;
        let dest = self
            .run_changed(move |ctx| activate(ctx, receipt, Some(welcome)))
            .await?;
        self.inner.route_change.send_replace(());
        rtk_env::failpoint!("succession.endpoint_saved")?;
        Ok(dest)
    }
}
