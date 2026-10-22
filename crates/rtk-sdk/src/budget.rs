//! Authenticated budget-reservation input from the owning broker/custodian ledger (§14.3).
//! The endpoint does not invent a ledger or treat a sender's claimed amount as a reservation.
use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{PublicHeader, Signed, Statement};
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
            reservation.verify(&ctx.inner.trust.broker)?;
            let r = &reservation.statement;
            if r.maximum == 0
                || r.ledger.is_empty()
                || r.ledger.len() > 128
                || r.reserved_at > ctx.now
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
                old.verify(&ctx.inner.trust.broker)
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
pub(crate) fn check(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    header: &PublicHeader,
) -> Result<()> {
    if header.kind != rtk_types::Kind::Request {
        return Ok(());
    }
    let Some(claim) = &header.budget_claim else {
        return if record.policy.policy.swarm_budget.is_some() {
            Err(Outcome::BudgetDenied.into())
        } else {
            Ok(())
        };
    };
    let proof: Signed<BudgetReservation> = ctx
        .tx
        .get(
            RESERVED,
            &crate::request::key(record.space, header.request_id),
        )?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    let r = proof
        .verify(&ctx.inner.trust.broker)
        .map_err(|_| crate::store::corrupt("budget reservation"))?;
    if r.commitment != header.content_commitment
        || r.space != record.space
        || r.request != header.request_id
        || r.ledger != claim.ledger
        || claim.amount == 0
        || claim.amount > r.maximum
        || r.expires <= ctx.now
        || r.policy_generation != record.policy.generation
    {
        return Err(Outcome::BudgetDenied.into());
    }
    Ok(())
}
