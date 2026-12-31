//! Authenticated budget-reservation input from the owning broker/custodian ledger (§14.3).
//! The endpoint does not invent a ledger or treat a sender's claimed amount as a reservation.
use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Signed, Statement};
use rtk_types::{Generation, Outcome, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetReservation {
    pub space: SpaceId,
    pub request: RequestId,
    pub ledger: String,
    pub maximum: u64,
    pub commitment: rtk_crypto::ContentCommitment,
    pub policy_generation: Generation,
    pub reserved_at: Timestamp,
    pub expires: Timestamp,
}
impl Statement for BudgetReservation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.budget-reservation", KeyClass::Broker)
    }
}
const RESERVED: &str = "budget-reservation";
impl Endpoint {
    /// The ledger service signs only after durably reserving a defensible maximum. Repeated
    /// use stays bound to the same logical request, whose effect/claim fencing is independent.
    pub async fn record_budget_reservation(
        &self,
        reservation: Signed<BudgetReservation>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let sequencer = crate::sequencer::key(ctx, reservation.statement.space)?;
            reservation.verify(&sequencer)?;
            let r = &reservation.statement;
            if r.maximum == 0
                || r.ledger.is_empty()
                || r.ledger.len() > 128
                || r.reserved_at.is_ahead_of(ctx.now)
                || r.expires <= ctx.now
                || r.expires <= r.reserved_at
            {
                return Err(Outcome::BudgetDenied.into());
            }
            let record = crate::space::load(ctx.tx, r.space)?;
            if r.policy_generation != record.policy.generation {
                return Err(Outcome::PolicyInputStale.into());
            }
            let key = crate::request::key(r.space, r.request);
            if let Some(old) = ctx.tx.get::<Signed<BudgetReservation>>(RESERVED, &key)? {
                old.verify(&sequencer)
                    .map_err(|_| crate::store::corrupt("budget reservation"))?;
                if old != reservation {
                    return Err(Outcome::CasConflict.into());
                }
            }
            ctx.tx.put(RESERVED, &key, &reservation)?;
            crate::receive::retry_waiting(ctx)
        })
        .await
    }
}
/// Recheck a proposed debit before it leaves the endpoint, including a prepared retry.
/// Only the resulting spend rights are projected to the broker, never the sealed andon.
pub(crate) fn admit_claim(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    meta: &crate::outbox::SendMeta,
) -> Result<()> {
    check_claim(
        ctx,
        record,
        meta.kind == rtk_types::Kind::Request,
        &meta.audience,
        meta.thread,
        meta.parent_request,
        meta.budget_claim.as_ref(),
    )
}

pub(crate) fn check_claim(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    request: bool,
    audience: &rtk_proto::Audience,
    thread: rtk_types::ThreadId,
    parent: Option<RequestId>,
    claim: Option<&rtk_proto::BudgetClaim>,
) -> Result<()> {
    let Some(claim) = claim else {
        if request
            && record.policy.policy.swarm_budget.is_some()
            && !to_itself(audience, Some(ctx.principal()?))
        {
            return Err(Outcome::BudgetDenied.into());
        }
        return Ok(());
    };
    if claim.amount == 0 {
        return Err(Outcome::BudgetDenied.into());
    }
    if ctx.delegate.is_some() || crate::andon::on_own_work(ctx, record.space)?.engaged() {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::identity_journal::require_high_risk(ctx)?;
    spend(
        ctx,
        record,
        ctx.principal()?,
        Some(ctx.inner.device),
        Some(thread),
        parent,
        &claim.ledger,
    )
}

pub(crate) fn spend(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    principal: rtk_types::PrincipalId,
    device: Option<rtk_types::DeviceId>,
    thread: Option<rtk_types::ThreadId>,
    lineage: Option<RequestId>,
    ledger: &str,
) -> Result<()> {
    let mut operation = rtk_policy::OperationRequest::new("spend", Vec::new());
    operation.space = Some(record.space);
    operation.thread = thread;
    operation.budget = Some(ledger.to_owned());
    let decision = crate::authority::DecisionFacts::read(
        ctx,
        record,
        principal,
        &operation,
        rtk_policy::Boundary::BudgetReservation,
        device,
        lineage,
    )?
    .evaluate(&ctx.inner.registry, record, principal, &operation);
    if !decision.allowed {
        return Err(decision.outcome.unwrap_or(Outcome::PolicyDenied).into());
    }
    Ok(())
}

pub(crate) fn check(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    signed: &rtk_proto::SignedHeader,
    annotation: &rtk_proto::SignedAnnotation,
    deadline: Timestamp,
) -> Result<()> {
    let header = &signed.statement;
    if header.kind != rtk_types::Kind::Request {
        return Ok(());
    }
    let Some(claim) = &header.budget_claim else {
        // The budgets of a `swarm` bound the work members ask of each other (§6.15). A request
        // whose sender alone is its audience asks nobody: it journals an act of the sender's own,
        // such as the use of a secret, which its own budget and rate bound.
        return if record.policy.policy.swarm_budget.is_none()
            || to_itself(
                &header.audience,
                crate::facts::principal_of(ctx.tx, header.sender_device)?,
            ) {
            Ok(())
        } else {
            Err(Outcome::BudgetDenied.into())
        };
    };
    // Spending is a high-risk right: withheld while the sender's principal is inside a recovery
    // window, and from a recovered device whose recovery was vetoed (§4.6).
    let sender = crate::facts::principal_of(ctx.tx, header.sender_device)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    if crate::identity_journal::withheld_from(
        ctx.tx,
        &ctx.inner.trust,
        ctx.now,
        sender,
        header.sender_device,
    )? {
        return Err(Outcome::PolicyDenied.into());
    }
    spend(
        ctx,
        record,
        sender,
        Some(header.sender_device),
        Some(header.thread),
        header.parent_request,
        &claim.ledger,
    )?;
    let r = proof(ctx, signed, annotation, deadline)?.ok_or(Outcome::PolicyInputStale)?;
    if r.commitment != header.content_commitment
        || r.space != record.space
        || r.request != header.request_id
        || r.ledger != claim.ledger
        || claim.amount == 0
        || claim.amount > r.maximum
        || r.expires <= ctx.now
    {
        return Err(Outcome::BudgetDenied.into());
    }
    Ok(())
}

fn to_itself(audience: &rtk_proto::Audience, sender: Option<rtk_types::PrincipalId>) -> bool {
    matches!(audience, rtk_proto::Audience::Principals(only)
        if only.len() == 1 && only.first().copied() == sender)
}

/// The native sequencer commits the debit and message together. Its delivery signature
/// covers the digest of the entire signed header, including the claim, request and
/// commitment. Only use that receipt with a published slice. Other ledger services
/// supply an independent signed reservation through record_budget_reservation.
pub(crate) fn proof(
    ctx: &Ctx<'_>,
    signed: &rtk_proto::SignedHeader,
    annotation: &rtk_proto::SignedAnnotation,
    deadline: Timestamp,
) -> Result<Option<BudgetReservation>> {
    let h = &signed.statement;
    let Some(claim) = &h.budget_claim else {
        return Ok(None);
    };
    if let Some(proof) = ctx
        .tx
        .get::<Signed<BudgetReservation>>(RESERVED, &crate::request::key(h.space, h.request_id))?
    {
        proof
            .verify(&crate::sequencer::kept_key(ctx, h.space, &proof)?)
            .map_err(|_| crate::store::corrupt("budget reservation"))?;
        if proof.statement.policy_generation
            != crate::space::load(ctx.tx, h.space)?.policy.generation
        {
            return Err(Outcome::BudgetDenied.into());
        }
        return Ok(Some(proof.statement));
    }
    let Some(policy) = ctx
        .tx
        .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, h.space.as_bytes())?
    else {
        return Ok(None);
    };
    let receipt = annotation
        .verify(&crate::sequencer::key_of(ctx, annotation)?)
        .map_err(|_| crate::store::corrupt("budget annotation"))?;
    if receipt.space != h.space || receipt.header_digest != signed.digest()? {
        return Err(crate::store::corrupt("budget header"));
    }
    if policy
        .budgets
        .get(&claim.ledger)
        .is_none_or(|slice| slice.ceiling < claim.amount)
        || claim.amount == 0
        || h.policy_generation > policy.generation
    {
        return Err(Outcome::BudgetDenied.into());
    }
    Ok(Some(BudgetReservation {
        space: h.space,
        request: h.request_id,
        ledger: claim.ledger.clone(),
        maximum: claim.amount,
        commitment: h.content_commitment,
        policy_generation: h.policy_generation,
        reserved_at: receipt.delivered_at,
        expires: deadline,
    }))
}
