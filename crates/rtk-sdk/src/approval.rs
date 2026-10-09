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
    Approval, ApprovalDigest, CeremonyChannel, CeremonyConfirmation, Proposal, Signed,
};
use rtk_types::{
    ControllerSeparation, DeviceId, EffectClass, MessageRef, Outcome, PrincipalId, RequestId,
    SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::ceremony::{self, Separation};
use crate::endpoint::Ctx;
use crate::error::{Result, SdkError};
use crate::facts;
use crate::request::RequestRecord;
use crate::space::SpaceRecord;
use crate::store::{Tx, kind};

pub(crate) const CEREMONY_CONTROL: &str = "rtk-sdk.ceremony";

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
    evidence
        .signed_approval
        .verify(&facts::device_key(ctx.tx, ctx.now, sender, device)?)?;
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

/// The approvers a request's approval is counted against: the space members holding
/// `approval:sign`, never the requester itself.
fn named_approvers(record: &SpaceRecord, requester: PrincipalId) -> BTreeSet<PrincipalId> {
    record
        .policy
        .rights
        .keys()
        .filter(|principal| **principal != requester)
        .filter(|principal| record.policy.holds(**principal, "approval:sign"))
        .copied()
        .collect()
}

fn consumed(tx: &Tx<'_>, digest: &ApprovalDigest) -> Result<bool> {
    tx.exists(kind::APPROVAL_CONSUMED, &digest.0)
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
        if tx.get::<(SpaceId, RequestId)>(kind::APPROVAL_CONSUMED, &digest.0)?
            != Some((space, request))
        {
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
    let descriptor = ctx.inner.registry.resolve(op);
    if !required(record, &descriptor) {
        return Ok(BTreeSet::new());
    }
    let request = held.request_id();
    let named = named_approvers(record, held.requester);
    let marks = facts::marks(ctx.tx)?;
    // An approver whose standing cannot be checked within the revocation feed's freshness bound
    // fails closed (§6.9 step 7).
    let standing_fresh = marks.revocation.is_some_and(|(_, at)| {
        at <= ctx.now
            && ctx.now.saturating_since(at) <= rtk_types::defaults::REVOCATION_FEED_FRESHNESS
    });
    let stored: Vec<(Vec<u8>, HeldApproval)> = ctx
        .tx
        .scan(kind::APPROVAL, &crate::request::key(held.space, request))?;
    let mut candidates = Vec::new();
    for (_, approval) in stored {
        let Ok(digest) = approval.approval.digest() else {
            continue;
        };
        if selected.is_some_and(|set| !set.contains(&digest)) {
            continue;
        }
        if let Some(owner) = ctx
            .tx
            .get::<(SpaceId, RequestId)>(kind::APPROVAL_CONSUMED, &digest.0)?
            && (selected.is_none() || owner != (held.space, held.request_id()))
        {
            continue;
        }
        let Some(approver) = facts::load(ctx.tx, approval.principal)? else {
            continue;
        };
        let Ok(devices) = approver.device_set(ctx.now) else {
            continue;
        };
        let Some(device) = devices
            .device(approval.device)
            .filter(|device| device.is_active())
        else {
            continue;
        };
        let human = approver.credential.statement.kind == rtk_proto::PrincipalKind::Human;
        let (ceremony_confirmed, separation) = match ctx
            .tx
            .get::<CeremonyEvidence>(kind::CEREMONY_EVIDENCE, &digest.0)?
        {
            Some(evidence)
                if ceremony::separated_device(
                    ctx,
                    approval.principal,
                    evidence.confirmation.statement.device,
                )
                .is_ok()
                    && ceremony_matches(
                        &evidence,
                        &approval.approval,
                        &devices,
                        &descriptor.args_schema_id,
                        args,
                        ctx.now,
                    ) =>
            {
                (
                    true,
                    match evidence.confirmation.statement.channel {
                        CeremonyChannel::SeparateDevice => ControllerSeparation::Cc1,
                        CeremonyChannel::HardwareAuthenticator => ControllerSeparation::Cc2,
                        CeremonyChannel::SharedShell => ControllerSeparation::Cc3,
                    },
                )
            }
            _ => (false, ControllerSeparation::Cc3),
        };
        candidates.push(ApprovalCandidate {
            approval: approval.approval,
            key: device.current_key(),
            principal: approval.principal,
            bridge_asserted: false,
            standing_fresh,
            ceremony_confirmed,
            separation,
            human,
        });
    }
    let context = ApprovalContext {
        space: held.space,
        policy_generation: record.policy.generation,
        op: op.to_owned(),
        args: args.to_vec(),
        scope: ceremony::operation_scope(op, args, held.message())?,
        request,
        request_generation: ceremony::REQUEST_GENERATION,
        threshold: record.policy.approval_threshold.max(1),
        named_approvers: named,
        authority: Ok(()),
        human_required: descriptor.ceremony_required,
    };
    let plan = ApprovalBook::default().evaluate(&context, &candidates, ctx.now)?;
    Ok(plan.digests().clone())
}

/// Whether ceremony evidence completes the human decision behind `approval`: the proposal is
/// exactly that approval as a human-approval decision, and the confirmation meets the four
/// completion conditions (a shell confirmation does not: F1 makes it `separation-required`).
fn ceremony_matches(
    evidence: &CeremonyEvidence,
    approval: &Signed<Approval>,
    devices: &rtk_identity::DeviceSet,
    schema: &str,
    args: &[u8],
    now: Timestamp,
) -> bool {
    let Ok(proposal) = ceremony::restore_approval(&evidence.proposal, args) else {
        return false;
    };
    let Ok(ceremony::TypedDecision::HumanApproval(decided)) = ceremony::decision(&proposal) else {
        return false;
    };
    decided.approval == approval.statement
        && decided.schema == schema
        && evidence.proposal.principal == approval.statement.approver_principal
        && ceremony::complete(
            &proposal,
            &evidence.confirmation,
            devices,
            Separation::Required,
            // The confirmation must have been given within the proposal's lifetime; evaluating
            // it later is not a new confirmation.
            evidence.confirmation.statement.confirmed_at.min(now),
        )
        .is_ok()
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
