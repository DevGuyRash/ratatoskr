//! §14.3: a call to a provider adapter is admitted only after its defensible maximum is reserved
//! against a monetary ledger, and settles on the usage the provider reported. `rtk run` and
//! `secret.use` share it.
use crate::ops::domain;
use crate::{Error, Result};
use rtk_custodian::ModelReservation;
use rtk_custodian::adapter::{OperationManifest, ParamMap};
use rtk_delivery::{BudgetCommand, BudgetId, CostInput, ProviderModel, Reservation};
use rtk_env::log::{Step, note};
use rtk_sdk::{EffectPermit, Endpoint};
use rtk_secrets::policy::Parameter;
use rtk_types::{HasOutcome, Outcome, RequestId, SpaceId};

/// A provider call's reservation: the ledger and the durable reservation of its maximum.
#[derive(Clone)]
pub(crate) struct ProviderBudget {
    pub ledger: BudgetId,
    reservation: Reservation,
    usage_reference: Option<[u8; 32]>,
}

/// Whether `operation` calls a provider that charges for it.
pub(crate) use rtk_sdk::secret_driver::bound::charges;

pub(crate) fn cost_input(
    adapter: &str,
    operation: &OperationManifest,
    parameters: Option<&ParamMap>,
) -> Result<(CostInput, ProviderModel)> {
    let Some(Parameter::Text(model)) = parameters.and_then(|p| p.get("model")) else {
        return Err(Error::malformed("a provider call names its model"));
    };
    let max_output = match parameters.and_then(|parameters| parameters.get("max_tokens")) {
        Some(Parameter::Integer(tokens)) if *tokens > 0 => *tokens as u64,
        _ => return Err(Error::malformed("a provider call names its output limit")),
    };
    Ok((
        CostInput {
            // A token is at least one byte of the conversation.
            max_input: operation.content_max,
            max_output: Some(max_output),
            provider_output_cap: true,
            // A provider call declares no tool or side effect beyond itself.
            tool_cost: Some(0),
        },
        ProviderModel {
            adapter: adapter.to_owned(),
            model: model.clone(),
        },
    ))
}

impl ProviderBudget {
    /// Reserve every input token the conversation of `operation` can hold, and the output that
    /// the provider's own limit is set to.
    pub(crate) async fn reserve(
        endpoint: &Endpoint,
        ledger: BudgetId,
        space: SpaceId,
        request: RequestId,
        adapter: &str,
        operation: &OperationManifest,
        parameters: Option<&ParamMap>,
    ) -> Result<Self> {
        let (input, model) = cost_input(adapter, operation, parameters)?;
        endpoint
            .reserve_provider(ledger, space, request, input, model)
            .await
            .map_err(|error| Error::refused(error.outcome(), "provider budget reservation"))?;
        let binding = endpoint
            .model_cost_binding(ledger, request)
            .await
            .map_err(domain)?;
        let usage_reference = binding
            .report_key
            .as_ref()
            .map(|_| binding.usage_reference())
            .transpose()
            .map_err(domain)?;
        let reservation = binding
            .reservation
            .ok_or_else(|| Error::refused(Outcome::BudgetUnboundable, "provider call maximum"))?;
        Ok(Self {
            ledger,
            reservation,
            usage_reference,
        })
    }

    /// The reservation as the custodian checks it, bound to this attempt's external key and to the
    /// digest of the conversation.
    pub(crate) fn bound(
        &self,
        permit: &EffectPermit,
        conversation: Option<[u8; 32]>,
    ) -> Result<ModelReservation> {
        let digest = conversation
            .ok_or_else(|| Error::malformed("a provider call names its conversation"))?;
        Ok(
            ModelReservation::from_reserved(&self.reservation, permit.ext_key, digest)
                .map_err(domain)?
                .with_usage_reference(self.usage_reference),
        )
    }
}

/// The input and output tokens a provider adapter's projection reports.
pub(crate) fn usage(output: &serde_json::Value) -> Option<(u64, u64)> {
    Some((
        output["input_tokens"].as_u64()?,
        output["output_tokens"].as_u64()?,
    ))
}

/// Settle a provider call's reservation (§14.3, spec 12 §4.3). A call never marked started cannot
/// have reached the provider: it is cancelled, which releases the reservation. A started call
/// settles on `usage`: the provider's as the custodian received it over its authenticated channel,
/// or none at all, (0, 0), when the custodian states that it refused the use at admission, with
/// nothing sent for it. Without a usage, after a lost answer or a failure after admission, it is
/// held at the reserved maximum, disputed until usage reports reconcile it (spec 12 §6, 15-16).
/// Settlement does not wait on the use ledger's publication.
pub(crate) async fn settle(
    endpoint: &Endpoint,
    ledger: BudgetId,
    request: RequestId,
    started: bool,
    usage: Option<(u64, u64)>,
) {
    if !started {
        cancel_unstarted(endpoint, ledger, request).await;
        return;
    }
    let settled = match usage {
        Some((input, output)) => endpoint
            .settle_provider_usage(ledger, request, input, output)
            .await
            .is_ok(),
        None => false,
    };
    if !settled
        && let Err(error) = endpoint
            .monetary_budget(BudgetCommand::Ambiguous { ledger, request })
            .await
    {
        note!(
            Warn,
            Step::Gateway,
            "provider reservation stays reserved until recovery settles it",
            request,
            outcome = error.outcome()
        );
    }
}

/// Cancel a provider call's reservation (§14.3, spec 12 §4.3): one the call never marked started
/// was proved never sent and is released; a started one still reserved is held at its maximum,
/// disputed; a settled or disputed one is left as it is.
pub(crate) async fn cancel_unstarted(endpoint: &Endpoint, ledger: BudgetId, request: RequestId) {
    if let Err(error) = endpoint
        .monetary_budget(BudgetCommand::Cancel { ledger, request })
        .await
    {
        note!(
            Warn,
            Step::Gateway,
            "reservation of a provider call that was not sent stays until recovery settles it",
            request,
            outcome = error.outcome()
        );
    }
}

/// Keep the original use alive to finish accounting. A stop goes over a separate
/// authenticated connection because the use connection is waiting for its answer.
pub(crate) async fn watch<T>(
    endpoint: &Endpoint,
    ledger: BudgetId,
    permit: &EffectPermit,
    peer: &crate::custody::CustodianPeer,
    work: impl std::future::Future<Output = T>,
) -> T {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let interrupt = async {
        if let Err(error) = endpoint
            .wait_provider_cancel(ledger, permit.space, permit.request)
            .await
        {
            note!(
                Warn,
                Step::Gateway,
                "provider cancellation unavailable; the call runs to its end",
                space = permit.space,
                request = permit.request,
                attempt = permit.attempt,
                outcome = error.outcome()
            );
            return;
        }
        loop {
            match peer
                .gate(GateCall::CancelGeneration {
                    attempt: permit.attempt,
                    ext_key: permit.ext_key,
                })
                .await
            {
                Ok(GateAnswer::Done) => return,
                // Authorization and transport setup can still be in progress. This
                // signal is idempotent and never starts or repeats a generation.
                _ => tokio::time::sleep(std::time::Duration::from_millis(25)).await,
            }
        }
    };
    tokio::pin!(work);
    tokio::select! {
        answer = &mut work => answer,
        () = interrupt => work.await,
    }
}
