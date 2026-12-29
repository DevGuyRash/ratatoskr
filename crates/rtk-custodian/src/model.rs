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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) unpriced: bool,
    price_version: rtk_types::Generation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) usage_reference: Option<[u8; 32]>,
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
            usage_reference: None,
            attempt: reservation.id,
            external_key,
            content_hash,
            output_limit: reservation.maximum.provider_output_limit(),
            maximum_cost: reservation.maximum.amount(),
            unpriced: reservation.maximum.unpriced(),
            price_version: reservation.maximum.price_version(),
        })
    }
    /// Bind the provider-visible correlation value to the same passport as the limit.
    pub fn with_usage_reference(mut self, reference: Option<[u8; 32]>) -> Self {
        self.usage_reference = reference;
        self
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

type Call = (AttemptId, rtk_proto::ExtKey);

/// Bounded by the custodian's admitted use tasks. Only the HTTP future is
/// interrupted. The owning task must finish its ledger and attempt writes.
#[derive(Default)]
pub(crate) struct Generations(
    std::sync::Mutex<std::collections::HashMap<Call, std::sync::Arc<tokio::sync::Notify>>>,
);

struct InFlight<'a>(&'a Generations, Call);
impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.1);
    }
}
impl Generations {
    pub(crate) fn interrupt(&self, attempt: AttemptId, key: rtk_proto::ExtKey) -> bool {
        let active = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(stop) = active.get(&(attempt, key)) {
            stop.notify_one();
            return true;
        }
        false
    }

    pub(crate) async fn run<T>(
        &self,
        attempt: AttemptId,
        key: rtk_proto::ExtKey,
        send: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let id = (attempt, key);
        let stop = std::sync::Arc::new(tokio::sync::Notify::new());
        {
            let mut active = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let std::collections::hash_map::Entry::Vacant(slot) = active.entry(id) else {
                return Err(Error::unknown("provider call already active"));
            };
            slot.insert(stop.clone());
        }
        let _active = InFlight(self, id);
        tokio::select! {
            biased;
            // Keep authenticated usage if a complete answer already arrived.
            answer = send => answer,
            () = stop.notified() => Err(Error::unknown("provider connection cancelled")),
        }
    }
}
