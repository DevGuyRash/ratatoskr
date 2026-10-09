//! Stable provider-budget protocol data (§14.3). Present in every build so feature flags
//! do not change the RCE gate-call schema. The provider adapters themselves remain optional.
use crate::{Error, Result};
#[cfg(feature = "adapter-llm")]
use rtk_proto::{UseEffect, UseRequest};
use rtk_types::{AttemptId, Outcome};
use serde::{Deserialize, Serialize};

/// The gate's immutable reservation projection. Construct from a *durably persisted*
/// rtk-delivery reservation, never an agent's claimed budget. Its digest is passport-bound.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelReservation {
    attempt: AttemptId,
    external_key: rtk_proto::ExtKey,
    content_hash: [u8; 32],
    output_limit: u64,
    maximum_cost: u64,
    price_version: rtk_types::Generation,
}
impl ModelReservation {
    pub const fn output_limit(&self) -> u64 {
        self.output_limit
    }
    pub fn from_reserved(
        reservation: &rtk_delivery::Reservation,
        external_key: rtk_proto::ExtKey,
        content_hash: [u8; 32],
    ) -> Result<Self> {
        if reservation.state != rtk_delivery::ReservationState::Reserved {
            return Err(Outcome::BudgetDenied.into());
        }
        Ok(Self {
            attempt: reservation.id,
            external_key,
            content_hash,
            output_limit: reservation.maximum.provider_output_limit(),
            maximum_cost: reservation.maximum.amount(),
            price_version: reservation.maximum.price_version(),
        })
    }
    pub fn digest(&self) -> Result<String> {
        Ok(data_encoding::HEXLOWER.encode(&rtk_proto::tagged_digest(
            "ratatoskr.custodian.model-reservation",
            self,
        )?))
    }
    /// Settle the gate's ledger from an answer received directly over the authenticated
    /// custodian channel. Callers persist this rtk-delivery transition in their budget store.
    /// A missing usage report retains the maximum as disputed; it never refunds accepted work.
    pub fn settle(
        &self,
        ledger: &mut rtk_delivery::BudgetLedger,
        prices: rtk_delivery::PriceTable,
        answer: &crate::protocol::UseAnswer,
    ) -> Result<rtk_delivery::Reservation> {
        use rtk_types::HasOutcome;
        let existing = ledger
            .reservation(self.attempt)
            .ok_or_else(|| Error::from(Outcome::NotFound))?;
        if existing.maximum.amount() != self.maximum_cost || prices.version != self.price_version {
            return Err(Outcome::BudgetUnboundable.into());
        }
        let rtk_proto::UseResult::Done { output, .. } = &answer.result else {
            return ledger
                .settle_ambiguous(self.attempt)
                .map_err(|e| Error::from(e.outcome()));
        };
        let usage: serde_json::Value =
            serde_json::from_slice(output).map_err(|_| Error::from(Outcome::Malformed))?;
        let input = usage
            .get("input_tokens")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::from(Outcome::Malformed))?;
        let output = usage
            .get("output_tokens")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::from(Outcome::Malformed))?;
        let actual = input
            .checked_mul(prices.input_price)
            .and_then(|v| {
                output
                    .checked_mul(prices.output_price)
                    .and_then(|out| v.checked_add(out))
            })
            .ok_or_else(|| Error::from(Outcome::BudgetDenied))?;
        ledger
            .settle(self.attempt, actual)
            .map_err(|e| Error::from(e.outcome()))
    }
    #[cfg(feature = "adapter-llm")]
    pub(crate) fn verify(
        &self,
        request: &UseRequest,
        params: &crate::adapter::ParamMap,
    ) -> Result<()> {
        // A later journaled attempt of the same effect epoch reuses the original budget
        // reservation and external key; it must not reserve or spend a second maximum.
        if !matches!(request.effect, UseEffect::Journaled { ext_key, .. } if ext_key == self.external_key)
            || self.output_limit == 0
            || crate::adapter::schema::content_digest(params).ok() != Some(self.content_hash)
        {
            return Err(Outcome::BudgetDenied.into());
        }
        Ok(())
    }
}
