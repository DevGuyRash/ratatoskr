//! Approvals at the executor's commit point (§6.9, §20.1, F1).
//!
//! An operation needs approval when its registry entry says so, when it must be decided by a
//! human (a ceremony), or when its space's template requires approvals on E3 operations. The
//! executor then evaluates the approvals it holds for exactly that request with
//! `rtk-delivery`'s [`ApprovalBook`]: each signature independently, the binding to the space,
//! policy generation, operation, arguments, scope, request and request generation, the validity
//! window, the threshold of distinct named approvers, the approver's standing under a fresh
//! revocation feed, and for a human-required operation a completed ceremony on a separated
//! channel (a CC-3 confirmation is `separation-required`). Evaluation consumes nothing; the
//! approvals are consumed in the attempt's single journal append (E2/E3) or at the tool call
//! that commits an E1 operation, and a consumed approval never counts again.

use std::collections::BTreeSet;

use rtk_delivery::{ApprovalBook, ApprovalCandidate, ApprovalContext};
use rtk_proto::{
    Approval, ApprovalDigest, ApprovalRequestPayload, Audience, CeremonyConfirmation, Proposal,
    Signed,
};
use rtk_types::{
    ControllerSeparation, DeviceId, EffectClass, MessageRef, Outcome, PrincipalId, RequestId, Seq,
    SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::ceremony::{self, Separation};
use crate::endpoint::Ctx;
use crate::error::{Result, SdkError};
use crate::facts;
use crate::ops::ApprovalRequest;
use crate::request::RequestRecord;
use crate::space::SpaceRecord;
use crate::store::{Tx, kind};

/// Proof that must be sequenced before a human answer leaves, by answer outbox ID.
pub(crate) const REQUIRED_PROOF: &str = "approval-required-proof";
pub(crate) const CEREMONY_CONTROL: &str = "rtk-sdk.ceremony";
pub(crate) const REVOKE_CONTROL: &str = "rtk-sdk.approval-revoke";
/// Who hears a proposed approval once its person confirms it, by the proposal's ID.
pub(crate) const PROPOSED_AUDIENCE: &str = "approval-audience";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Revocation {
    approval: Signed<Approval>,
    message: MessageRef,
    device: DeviceId,
    at: Timestamp,
}

impl rtk_proto::Statement for Revocation {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.sdk.approval-revoke",
            rtk_crypto::KeyClass::Device,
        )
    }
}

impl crate::Endpoint {
    /// The members of `space` its policy names as approvers, without `excluded` (§6.9).
    pub async fn approvers(
        &self,
        space: SpaceId,
        excluded: Vec<PrincipalId>,
    ) -> Result<BTreeSet<PrincipalId>> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            Ok(named_approvers(&record, &excluded, ctx.now))
        })
        .await
    }

    /// Whether the people `space`'s policy names as approvers, without `excluded`, are enough to
    /// approve what a person has to decide (§6.9, §17.6).
    pub async fn people_can_approve(
        &self,
        space: SpaceId,
        excluded: Vec<PrincipalId>,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let threshold = record.policy.approval_threshold.max(1);
            Ok(named_people(ctx, &record, &excluded)?.len() >= threshold)
        })
        .await
    }

    /// Withdraw this principal's approval before its durable consumption. A false result
    /// tells the approver that the observed commit point has already passed (§6.9).
    pub async fn revoke_approval(
        &self,
        message: MessageRef,
        client: &crate::BrokerClient,
    ) -> Result<bool> {
        let digest = self
            .run(move |ctx| {
                let approvals: Vec<(Vec<u8>, HeldApproval)> =
                    ctx.tx.scan(kind::APPROVAL, message.space.as_bytes())?;
                let approval = approvals
                    .into_iter()
                    .map(|(_, approval)| approval)
                    .find(|approval| approval.message == message)
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                if approval.principal != ctx.principal()? {
                    return Err(Outcome::PolicyDenied.into());
                }
                let digest = approval.approval.digest()?;
                // Consumed at the commit point: it is too late, and the approver is told so.
                Ok((digest, consumed(ctx.tx, &digest)?))
            })
            .await?;
        let (digest, spent) = digest;
        if spent {
            return Ok(false);
        }
        let query = rtk_broker::wire::ApprovalConsumptionQuery {
            space: message.space,
            approval: digest,
        };
        let status: rtk_broker::wire::ApprovalConsumptionStatus = client
            .request(&query, std::time::Duration::from_secs(30))
            .await?;
        if status.consumed {
            return Ok(false);
        }
        let id = self
            .run_changed(move |ctx| {
                let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                    .filter(|held| held.reference() == message)
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                let approvals: Vec<(Vec<u8>, HeldApproval)> =
                    ctx.tx.scan(kind::APPROVAL, message.space.as_bytes())?;
                let approval = approvals
                    .into_iter()
                    .map(|(_, approval)| approval)
                    .find(|approval| approval.message == message)
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                if approval.principal != ctx.principal()? {
                    return Err(Outcome::PolicyDenied.into());
                }
                let digest = approval.approval.digest()?;
                if consumed(ctx.tx, &digest)? {
                    return Ok(None);
                }
                if ctx.tx.exists(kind::APPROVAL_REVOKED, &digest.0)? {
                    return ctx.tx.get("approval-revoke-outbox", &digest.0);
                }
                ApprovalBook::default().revoke(
                    &approval.approval,
                    &crate::evidence::historical_signer(ctx, approval.device, &approval.approval)?,
                    ctx.now,
                    rtk_types::DurationMs::ZERO,
                )?;
                let revocation = Signed::sign(
                    Revocation {
                        approval: approval.approval,
                        message,
                        device: ctx.inner.device,
                        at: ctx.now,
                    },
                    ctx.inner.keys().signing(),
                )?;
                let body = rtk_codec::to_vec(&revocation)?;
                let mut compose = crate::Compose::new(
                    message.space,
                    held.header.statement.thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: REVOKE_CONTROL.into(),
                        body,
                    }),
                );
                // It repeats the approval, so it goes to whoever got that.
                compose.audience = held.header.statement.audience;
                let id = crate::outbox::queue(ctx, compose)?;
                ctx.tx.put(kind::APPROVAL_REVOKED, &digest.0, &revocation)?;
                ctx.tx.put("approval-revoke-outbox", &digest.0, &id)?;
                Ok(Some(id))
            })
            .await?;
        if let Some(id) = id {
            client
                .wait_accepted(id, std::time::Duration::from_secs(30))
                .await?;
        }
        let status: rtk_broker::wire::ApprovalConsumptionStatus = client
            .request(&query, std::time::Duration::from_secs(30))
            .await?;
        Ok(!status.consumed)
    }
}

pub(crate) fn record_revocation(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let revocation: Signed<Revocation> = rtk_codec::from_slice(bytes)?;
    let value = facts::sent(ctx, sender, device, &revocation)?;
    if value.device != device
        || value.approval.statement.approver_principal != sender
        || value.message.space != space
        || value.approval.statement.space_id != space
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let approvals: Vec<(Vec<u8>, HeldApproval)> = ctx.tx.scan(kind::APPROVAL, space.as_bytes())?;
    let approval = approvals
        .into_iter()
        .map(|(_, approval)| approval)
        .find(|approval| approval.message == value.message && approval.approval == value.approval)
        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
    value.approval.verify(&crate::evidence::historical_signer(
        ctx,
        approval.device,
        &value.approval,
    )?)?;
    let digest = value.approval.digest()?;
    if !consumed(ctx.tx, &digest)? {
        ctx.tx.put(kind::APPROVAL_REVOKED, &digest.0, &revocation)?;
    }
    Ok(())
}

/// By space: the commit that let this device in again.
const RETURNED: &str = "approval-before-return";

/// This device comes back to `space` with the state of a member at `commit`. An approval is no part of
/// that, and whether one was revoked meanwhile nobody tells it: what was not used yet has to be given
/// again to count here. For the others it still counts, so its approver can go on to take it back.
pub(crate) fn returned(tx: &Tx<'_>, space: SpaceId, commit: Seq) -> Result<()> {
    tx.put(RETURNED, space.as_bytes(), &commit)
}

/// An approval as this endpoint holds it: the signed statement and the device that sent it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct HeldApproval {
    pub approval: Signed<Approval>,
    pub device: DeviceId,
    pub principal: PrincipalId,
    pub message: MessageRef,
}

/// The ceremony evidence an approver's endpoint sends with a human-required approval: the
/// proposal it rendered and the human's confirmation of its digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CeremonyEvidence {
    pub approval: ApprovalDigest,
    pub signed_approval: Signed<Approval>,
    pub proposal: Proposal,
    pub confirmation: Signed<CeremonyConfirmation>,
}

fn approval_key(space: SpaceId, request: RequestId, message: MessageRef) -> Vec<u8> {
    let mut key = crate::request::key(space, request);
    key.extend_from_slice(&message.seq.0.to_be_bytes());
    key
}

/// Record a sequenced approval. Only its own approver's devices send one.
pub(crate) fn record(
    tx: &Tx<'_>,
    space: SpaceId,
    message: MessageRef,
    device: DeviceId,
    principal: PrincipalId,
    approval: &Signed<Approval>,
) -> Result<()> {
    let statement = &approval.statement;
    if statement.space_id != space || statement.approver_principal != principal {
        return Ok(());
    }
    let key = rtk_proto::tagged_digest("ratatoskr.approval.local", statement)?;
    if let Some((at, signers)) =
        tx.get::<(Timestamp, Vec<rtk_proto::ControllerKeyId>)>("controller-approved", &key)?
    {
        crate::diagnostics::record_action(
            tx,
            &rtk_explain::explain::ControllerAction {
                at,
                signers,
                space,
                sequence: message.seq,
                action: rtk_explain::explain::ControllerUse::Approval {
                    request: statement.request_id,
                },
            },
        )?;
        tx.delete("controller-approved", &key)?;
    }
    tx.put(
        kind::APPROVAL,
        &approval_key(space, statement.request_id, message),
        &HeldApproval {
            approval: approval.clone(),
            device,
            principal,
            message,
        },
    )
}

/// Record the ceremony evidence of a human-required approval; it is checked when used.
pub(crate) fn record_ceremony(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    body: &[u8],
) -> Result<()> {
    let mut evidence: CeremonyEvidence = rtk_codec::from_slice(body)?;
    facts::sent(ctx, sender, device, &evidence.signed_approval)?;
    if evidence.signed_approval.digest()? != evidence.approval
        || evidence.signed_approval.statement.space_id != space
        || evidence.signed_approval.statement.approver_principal != sender
    {
        return Err(Outcome::PolicyDenied.into());
    }
    evidence.proposal = ceremony::compact_approval(&evidence.proposal)?;
    ctx.tx
        .put(kind::CEREMONY_EVIDENCE, &evidence.approval.0, &evidence)
}

/// Whether executing `op` in this space needs approvals at its commit point.
pub(crate) fn required(record: &SpaceRecord, descriptor: &rtk_policy::OperationDescriptor) -> bool {
    descriptor.approval_required
        || descriptor.ceremony_required
        || (record.policy.policy.approvals_on_e3 && descriptor.effect_class == EffectClass::E3)
}

/// An agent's first admission establishes management for the whole chain, including linked devices.
pub(crate) fn managed(facts: &crate::PrincipalFacts) -> bool {
    facts.credential.statement.kind == rtk_proto::PrincipalKind::Agent
        && facts.chain.first().is_some_and(|entry| {
            matches!(
                entry.certificate.statement.admitted_by,
                rtk_proto::Admitter::OrgEnrollment(_)
            )
        })
}

pub(crate) fn controller_required(ctx: &Ctx<'_>, request: &ApprovalRequest) -> Result<bool> {
    let descriptor = ctx.inner.registry.resolve(&request.op);
    if !rtk_policy::ApprovalRequirement::high_risk_operation(&descriptor) {
        return Ok(false);
    }
    let facts = facts::load(ctx.tx, ctx.principal()?)?.ok_or(Outcome::NotAdmitted)?;
    Ok(managed(&facts))
}

/// How long a decision of this principal's controllers may take to come into force, and to be carried
/// out then: one key's signature waits out the objection window of the principal's own credential,
/// which its org may have made longer than the shipped one (§3.9, §12.9).
pub(crate) fn settling_time(ctx: &Ctx<'_>) -> Result<rtk_types::DurationMs> {
    let facts = facts::load(ctx.tx, ctx.principal()?)?.ok_or(Outcome::NotAdmitted)?;
    Ok(facts
        .credential
        .statement
        .objection_windows
        .at(ctx.now)
        .saturating_add(rtk_types::defaults::SETTLED_REVEAL_LIFETIME))
}

/// Journal replay checks distinct current controller signatures, use threshold and vetoes.
/// Never infer approval from the number of keys enrolled or the number of devices that answered.
fn authorization(
    ctx: &Ctx<'_>,
    approval: &Approval,
    at: Timestamp,
) -> Result<Option<rtk_identity::StatementRecord>> {
    let schema = ctx.inner.registry.resolve(&approval.op_id).args_schema_id;
    let body = approval.controller_body(&schema)?;
    Ok(
        crate::identity_journal::applied(ctx, approval.approver_principal, |candidate| {
            candidate == &body
        })?
        .into_iter().find(|entry| {
            matches!(entry.state, rtk_identity::StatementState::Applied { at: effective } if effective <= at)
        }),
    )
}

/// A retry must send exactly what the controllers saw, including its original expiry and audience.
pub(crate) fn pending_decision(
    ctx: &Ctx<'_>,
    current: &Approval,
    audience: &Audience,
) -> Result<Option<Approval>> {
    let prefix = crate::request::key(current.space_id, current.request_id);
    for (_, id) in ctx
        .tx
        .scan::<rtk_types::ProposalId>("proposal-request", &prefix)?
    {
        let Some(proposal) = ceremony::pending(ctx.tx, id)? else {
            continue;
        };
        if proposal.expiry <= ctx.now || proposal.expiry > current.expiry {
            continue;
        }
        let ceremony::TypedDecision::HumanApproval(decision) = ceremony::decision(&proposal)?
        else {
            continue;
        };
        let approval = decision.approval;
        let mut expected = current.clone();
        expected.not_before = approval.not_before;
        expected.expiry = approval.expiry;
        if approval != expected
            || ctx
                .tx
                .get::<Audience>(PROPOSED_AUDIENCE, id.as_bytes())?
                .as_ref()
                != Some(audience)
        {
            continue;
        }
        let Some(entry) = authorization(ctx, &approval, ctx.now)? else {
            return Err(SdkError::CeremonyRequired(id));
        };
        ctx.tx.put(
            "controller-approved",
            &rtk_proto::tagged_digest("ratatoskr.approval.local", &approval)?,
            &(entry.sequenced_at, entry.verified_signers),
        )?;
        ctx.tx.delete(kind::PROPOSAL, id.as_bytes())?;
        ctx.tx.delete(PROPOSED_AUDIENCE, id.as_bytes())?;
        return Ok(Some(approval));
    }
    Ok(None)
}

/// A human with approval:sign may confirm their own gateway link unless the
/// space requires independent E3 approval (§6.9, §13.5). No other operation changes.
pub(crate) fn excluded_requester(
    record: &SpaceRecord,
    held: &RequestRecord,
) -> Option<PrincipalId> {
    (held.op != "link:create:L3" || record.policy.policy.approvals_on_e3).then_some(held.requester)
}

/// The approvers a space's policy names (§6.9): the members holding `approval:sign`, never one of
/// `excluded`, such as the requester itself.
pub(crate) fn named_approvers(
    record: &SpaceRecord,
    excluded: &[PrincipalId],
    now: Timestamp,
) -> BTreeSet<PrincipalId> {
    record
        .policy
        .rights
        .keys()
        .filter(|principal| !excluded.contains(principal))
        .filter(|principal| record.policy.holds_at(**principal, "approval:sign", now))
        .copied()
        .collect()
}

/// Those of [`named_approvers`] whose decision counts where a person has to decide (§6.9, §17.6): an
/// agent that holds `approval:sign` is none of them. Somebody this device has not learned to know may
/// be a person.
pub(crate) fn named_people(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    excluded: &[PrincipalId],
) -> Result<BTreeSet<PrincipalId>> {
    let mut people = named_approvers(record, excluded, ctx.now);
    for named in people.clone() {
        if crate::let_in::is_person(ctx, named)? == Some(false) {
            people.remove(&named);
        }
    }
    Ok(people)
}

/// Whether this member's own decision counts where a person has to decide. It is refused with
/// `separation-required` for an agent the space's policy names, and with `policy-denied` for
/// whoever it does not name.
pub(crate) fn may_decide(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<()> {
    let me = ctx.principal()?;
    if named_people(ctx, record, &[])?.contains(&me) {
        return Ok(());
    }
    Err(if named_approvers(record, &[], ctx.now).contains(&me) {
        Outcome::SeparationRequired.into()
    } else {
        Outcome::PolicyDenied.into()
    })
}

/// Whether `asked` asks for the operation of the request `held`, whose arguments are `args` (§6.9).
pub(crate) fn asks_for(
    held: &RequestRecord,
    args: &[u8],
    asked: &ApprovalRequestPayload,
) -> Result<bool> {
    let scope = ceremony::operation_scope(&held.op, args, held.message());
    Ok(held.op == asked.op
        && args == asked.args
        && asked.request_generation == ceremony::REQUEST_GENERATION
        && crate::receive::verdict(scope)?.is_ok_and(|scope| scope == asked.scope))
}

/// Who is asked whether the request `asked` names may go ahead (§6.3, §6.9): whoever it was made to,
/// whoever made it, and the approvers. Only the request this device validated says so, and only where
/// it is the very thing asked about. What covers future messages is asked of the whole space, and a
/// request made with a secret only of those who can say yes to it.
pub(crate) fn asked_of(
    ctx: &Ctx<'_>,
    space: SpaceId,
    asked: &ApprovalRequestPayload,
) -> Result<Audience> {
    if let Some(told) = crate::bridge_approval::told(ctx, space, asked)? {
        return Ok(Audience::Principals(told));
    }
    if crate::bridge_approval::is_standing(asked) {
        return Ok(Audience::ThreadSubscribers);
    }
    let held = crate::request::require(ctx.tx, space, asked.request_id)?;
    let args = crate::request::args(ctx.tx, space, asked.request_id)?;
    if !asks_for(&held, &args, asked)? {
        return Err(Outcome::TargetMismatch.into());
    }
    let mut audience = held.audience();
    if let Audience::Principals(told) = &mut audience {
        let record = crate::space::load(ctx.tx, space)?;
        told.extend(if ctx.inner.registry.resolve(&asked.op).ceremony_required {
            named_people(ctx, &record, &[])?
        } else {
            named_approvers(&record, &[], ctx.now)
        });
    }
    Ok(audience)
}

/// Who hears this member's decision on `request`: whoever the question it answers was put to. That
/// question is one message, and nothing else sent under the same ID or with the same contents counts.
/// Who was not asked can decide on a request it holds itself, and tells those it would ask.
pub(crate) fn answered_to(ctx: &Ctx<'_>, request: &ApprovalRequest) -> Result<Audience> {
    let Some(message) = request.question else {
        return asked_of(ctx, request.space, &request.payload());
    };
    let (question, asked) = crate::bridge_approval::read_question(ctx, message)?;
    if asked != *request {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(question.header.statement.audience)
}

fn consumed(tx: &Tx<'_>, digest: &ApprovalDigest) -> Result<bool> {
    tx.exists(kind::APPROVAL_CONSUMED, &digest.0)
}

/// Whether `approver` has answered the question `request`, put to `asked`, and the decision still
/// stands. A decision about anything else under the same request ID answers it as little as one that
/// did not reach everybody it was put to: either can be the answer to somebody else's question.
pub(crate) fn decided(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    request: &ApprovalRequest,
    asked: &Audience,
    approver: PrincipalId,
) -> Result<bool> {
    let operation = rtk_proto::operation_digest(&request.op, &request.args)?;
    let scope = request.scope.digest()?;
    let schema = ctx.inner.registry.resolve(&request.op).args_schema_id;
    for (held, evidence) in held_for(ctx, record.space, request.request, None, |_| true)? {
        let approval = &held.approval.statement;
        if held.principal == approver
            && approval.op_digest == operation
            && approval.scope_digest == scope
            && approval.policy_generation == record.policy.generation
            && ctx.now < approval.expiry
            && crate::receive::message(ctx.tx, record.space, held.message.seq)?
                .is_some_and(|answer| reaches(&answer.header.statement.audience, asked))
        {
            // An older sender could deliver an answer alone. A rejection also
            // completes the question, so check the ceremony independently of a grant.
            let Some(evidence) = evidence else { continue };
            let Some(person) = facts::load(ctx.tx, approver)? else {
                continue;
            };
            let Ok(devices) = person.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)
            else {
                continue;
            };
            if ceremony_matches(
                ctx,
                &evidence,
                &held.approval,
                &devices,
                &schema,
                &request.args,
                ctx.now,
            )?
            .is_some()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn reaches(told: &Audience, asked: &Audience) -> bool {
    match (told, asked) {
        (Audience::ThreadSubscribers, _) => true,
        (Audience::Principals(told), Audience::Principals(asked)) => told.is_superset(asked),
        (Audience::Principals(_), Audience::ThreadSubscribers) => false,
    }
}

/// Evaluate the approvals held for `held`'s request and the operation `op` with `args` now,
/// without consuming any. Returns the digests the commit point consumes: none when no approval
/// is required.
pub(crate) fn plan(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    held: &RequestRecord,
    op: &str,
    args: &[u8],
) -> Result<BTreeSet<ApprovalDigest>> {
    evaluate(ctx, record, held, op, args, None)
}

/// Recheck the actual selected approvals before the attempt-journal commit point (§6.9).
pub(crate) fn recheck(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    held: &RequestRecord,
    args: &[u8],
    selected: &BTreeSet<ApprovalDigest>,
) -> Result<()> {
    if evaluate(ctx, record, held, &held.op, args, Some(selected))? != *selected {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// After the commit point, revocation or expiry cannot withdraw this operation's approval.
/// Verify its durable consumption binding instead of evaluating its current validity.
pub(crate) fn committed(
    tx: &Tx<'_>,
    space: SpaceId,
    request: RequestId,
    selected: &BTreeSet<ApprovalDigest>,
) -> Result<()> {
    for digest in selected {
        // The binding is this endpoint's own record, made at the commit point: one that is gone
        // is a fault of its storage, and only one that names another request refuses.
        let bound: (SpaceId, RequestId) =
            tx.require(kind::APPROVAL_CONSUMED, &digest.0, "approval consumption")?;
        if bound != (space, request) {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    Ok(())
}

fn evaluate(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    held: &RequestRecord,
    op: &str,
    args: &[u8],
    selected: Option<&BTreeSet<ApprovalDigest>>,
) -> Result<BTreeSet<ApprovalDigest>> {
    let descriptor = crate::links::request_descriptor(ctx, record, op, args);
    if !required(record, &descriptor) {
        return Ok(BTreeSet::new());
    }
    let request = held.request_id();
    let decision = Decision {
        space: held.space,
        generation: record.policy.generation,
        op,
        args,
        schema: &descriptor.args_schema_id,
        scope: ceremony::operation_scope(op, args, held.message())?,
        request,
        named: named_approvers(record, excluded_requester(record, held).as_slice(), ctx.now),
        threshold: record.policy.approval_threshold.max(1),
        human_required: descriptor.ceremony_required,
        at: ctx.now,
        standing_fresh: standing_fresh(ctx, held.space)?,
        posture: true,
    };
    let stored = held_for(ctx, held.space, request, selected, |owner| {
        selected.is_some() && owner == (held.space, request)
    })?;
    judge(ctx, &decision, stored)
}

/// Whether the revocation feed vouches for an approver's standing now. An approver whose standing
/// cannot be checked within the feed's freshness bound fails closed (§6.9 step 7).
pub(crate) fn standing_fresh(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let bound = ctx.bounds()?.revocation_feed_freshness();
    let marks = facts::marks_in(ctx, space)?;
    Ok(marks
        .revocation
        .is_some_and(|(_, at)| at.is_fresh(ctx.now, bound)))
}

/// What a decision is judged against: the exact operation, its arguments and scope, and who may
/// count toward its threshold.
pub(crate) struct Decision<'a> {
    pub space: SpaceId,
    pub generation: rtk_types::Generation,
    pub op: &'a str,
    pub args: &'a [u8],
    pub schema: &'a str,
    pub scope: rtk_proto::ApprovalScope,
    pub request: RequestId,
    pub named: BTreeSet<PrincipalId>,
    pub threshold: usize,
    pub human_required: bool,
    /// The moment the approvals must be in force: the commit point.
    pub at: Timestamp,
    pub standing_fresh: bool,
    /// Whether the approver's confirming device must be separated by this endpoint's own
    /// device-posture facts. A member that joined after the approval cannot hold them.
    pub posture: bool,
}

/// An approval with the ceremony evidence that completes its human decision.
pub(crate) type Held = (HeldApproval, Option<CeremonyEvidence>);

/// The approvals this endpoint holds for `request` that are neither revoked nor consumed, nor from
/// before it was let in again ([`returned`]), with their ceremony evidence. `reusable` says whether an approval consumed by `owner` may still be
/// counted: the commit point's own re-check and an idempotent retry.
pub(crate) fn held_for(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    selected: Option<&BTreeSet<ApprovalDigest>>,
    reusable: impl Fn((SpaceId, RequestId)) -> bool,
) -> Result<Vec<Held>> {
    let stored: Vec<(Vec<u8>, HeldApproval)> = ctx
        .tx
        .scan(kind::APPROVAL, &crate::request::key(space, request))?;
    let returned: Option<Seq> = ctx.tx.get(RETURNED, space.as_bytes())?;
    let mut held = Vec::new();
    for (_, approval) in stored {
        let Ok(digest) = approval.approval.digest() else {
            continue;
        };
        // Its approver may have revoked it, and this device never read that.
        let given = approval.message.seq;
        if crate::missed::may_have_taken_back(ctx.tx, space, approval.principal, given)? {
            continue;
        }
        if ctx.tx.exists(kind::APPROVAL_REVOKED, &digest.0)? {
            continue;
        }
        if selected.is_some_and(|set| !set.contains(&digest)) {
            continue;
        }
        match ctx
            .tx
            .get::<(SpaceId, RequestId)>(kind::APPROVAL_CONSUMED, &digest.0)?
        {
            Some(owner) if !reusable(owner) => continue,
            None if returned.is_some_and(|returned| given < returned) => continue,
            _ => {}
        }
        let evidence = ctx
            .tx
            .get::<CeremonyEvidence>(kind::CEREMONY_EVIDENCE, &digest.0)?;
        held.push((approval, evidence));
    }
    Ok(held)
}

/// The approvals that count toward `decision`: each signature independently, the binding to the
/// space, policy generation, operation, arguments, scope and request, the window, the threshold of
/// distinct named approvers, and for a human decision a completed ceremony (§6.9, §20.1).
pub(crate) fn judge(
    ctx: &Ctx<'_>,
    decision: &Decision<'_>,
    stored: Vec<Held>,
) -> Result<BTreeSet<ApprovalDigest>> {
    let mut candidates = Vec::new();
    let high_risk = rtk_policy::ApprovalRequirement::high_risk_operation(
        &ctx.inner.registry.resolve(decision.op),
    );
    for (approval, evidence) in stored {
        let Some(approver) = facts::load(ctx.tx, approval.principal)? else {
            continue;
        };
        let Ok(devices) = approver.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust) else {
            continue;
        };
        let Some(device) = devices
            .device(approval.device)
            .filter(|device| device.is_active())
        else {
            continue;
        };
        if high_risk
            && managed(&approver)
            && authorization(ctx, &approval.approval.statement, decision.at)?.is_none()
        {
            continue;
        }
        let human = approver.credential.statement.kind == rtk_proto::PrincipalKind::Human;
        let separated = match evidence {
            Some(evidence)
                if !decision.posture
                    || crate::receive::verdict(ceremony::separated_by(
                        ctx,
                        approval.principal,
                        &evidence.confirmation.statement,
                        decision.at,
                    ))?
                    .is_ok() =>
            {
                ceremony_matches(
                    ctx,
                    &evidence,
                    &approval.approval,
                    &devices,
                    decision.schema,
                    decision.args,
                    decision.at,
                )?
            }
            _ => None,
        };
        candidates.push(ApprovalCandidate {
            approval: approval.approval,
            key: device.current_key(),
            principal: approval.principal,
            bridge_asserted: false,
            standing_fresh: decision.standing_fresh,
            ceremony_confirmed: separated.is_some(),
            separation: separated.unwrap_or(ControllerSeparation::Cc3),
            human,
        });
    }
    let context = ApprovalContext {
        space: decision.space,
        policy_generation: decision.generation,
        op: decision.op.to_owned(),
        args: decision.args.to_vec(),
        scope: decision.scope.clone(),
        request: decision.request,
        request_generation: ceremony::REQUEST_GENERATION,
        threshold: decision.threshold,
        named_approvers: decision.named.clone(),
        authority: Ok(()),
        human_required: decision.human_required,
    };
    let plan = ApprovalBook::default().evaluate(&context, &candidates, decision.at)?;
    Ok(plan.digests().clone())
}

/// Whether ceremony evidence completes the human decision behind `approval`: the proposal is
/// exactly that approval as a human-approval decision, and the confirmation meets the four
/// completion conditions (a shell confirmation does not: F1 makes it `separation-required`).
/// The class of the channel on which the person confirmed exactly `approval`, if they did so apart
/// from their agents.
fn ceremony_matches(
    ctx: &Ctx<'_>,
    evidence: &CeremonyEvidence,
    approval: &Signed<Approval>,
    devices: &rtk_identity::DeviceSet,
    schema: &str,
    args: &[u8],
    now: Timestamp,
) -> Result<Option<ControllerSeparation>> {
    // The proposal is this endpoint's own record, and decodes: what no longer does is a fault of
    // its storage, and is not a decision that differs from this approval.
    let Ok(proposal) =
        crate::receive::verdict(ceremony::restore_approval(&evidence.proposal, args))?
    else {
        return Ok(None);
    };
    if decides(&proposal, approval, schema).is_none() {
        return Ok(None);
    }
    // The confirmation must have been given within the proposal's lifetime; evaluating it later is
    // not a new confirmation.
    let in_time = evidence.confirmation.statement.confirmed_at.min(now);
    let Ok(worth) = crate::receive::verdict(ceremony::worth(
        ctx,
        proposal.principal,
        &evidence.confirmation.statement,
        now,
    ))?
    else {
        return Ok(None);
    };
    Ok(
        ceremony::complete_as(&proposal, &evidence.confirmation, devices, worth, in_time)
            .is_ok()
            .then_some(worth),
    )
}

/// The scope `proposal` is about, if it is the human decision to give exactly `approval`.
fn decides(
    proposal: &Proposal,
    approval: &Signed<Approval>,
    schema: &str,
) -> Option<rtk_proto::ApprovalScope> {
    let Ok(ceremony::TypedDecision::HumanApproval(decided)) = ceremony::decision(proposal) else {
        return None;
    };
    (decided.approval == approval.statement
        && decided.schema == schema
        && proposal.principal == approval.statement.approver_principal)
        .then_some(decided.scope)
}

/// What the evidence another member sent beside `approval` shows to every member alike: that one of
/// the approver's own `devices` confirmed exactly that decision in time, on which channel, and the
/// scope the decision was about. `None` where it shows something else. Evidence that does not decode
/// is an error of whoever sent it.
pub(crate) fn confirmed_by(
    ctx: &Ctx<'_>,
    evidence: &CeremonyEvidence,
    approval: &Signed<Approval>,
    devices: &rtk_identity::DeviceSet,
    schema: &str,
    args: &[u8],
    now: Timestamp,
) -> Result<Option<(ControllerSeparation, rtk_proto::ApprovalScope)>> {
    let Some(proposal) = ceremony::restore_received(&evidence.proposal, args)? else {
        return Ok(None);
    };
    let Some(scope) = decides(&proposal, approval, schema) else {
        return Ok(None);
    };
    let confirmed = &evidence.confirmation.statement;
    let signed = devices
        .device(confirmed.device)
        .filter(|device| device.is_active())
        .is_some_and(|device| evidence.confirmation.verify(&device.current_key()).is_ok());
    let in_time = confirmed.confirmed_at.min(now);
    let Ok(worth) =
        crate::receive::verdict(ceremony::worth(ctx, proposal.principal, confirmed, now))?
    else {
        return Ok(None);
    };
    let holds = signed
        && ceremony::confirmed_in_form(&proposal, confirmed, worth, Separation::Required, in_time)
            .is_ok();
    Ok(holds.then_some((worth, scope)))
}

/// Mark approvals consumed: at the attempt's acknowledged journal append, or at an E1 commit.
pub(crate) fn consume(
    tx: &Tx<'_>,
    digests: &BTreeSet<ApprovalDigest>,
    space: SpaceId,
    request: RequestId,
) -> Result<()> {
    for digest in digests {
        if consumed(tx, digest)? {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
        tx.put(kind::APPROVAL_CONSUMED, &digest.0, &(space, request))?;
    }
    Ok(())
}

/// Restore an already journaled consumption idempotently, without consuming it a second time.
pub(crate) fn restore_consumption(
    tx: &Tx<'_>,
    digests: &BTreeSet<ApprovalDigest>,
    space: SpaceId,
    request: RequestId,
) -> Result<()> {
    for digest in digests {
        if let Some(old) = tx.get::<(SpaceId, RequestId)>(kind::APPROVAL_CONSUMED, &digest.0)? {
            if old != (space, request) {
                return Err(Outcome::PolicyDenied.into());
            }
        } else {
            tx.put(kind::APPROVAL_CONSUMED, &digest.0, &(space, request))?;
        }
    }
    Ok(())
}
