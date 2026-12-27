//! Signed withdrawal of broken mechanisms (PRD §23.4): the local API applies a release signer's
//! withdrawal statement through the SDK, and the secret use path refuses a use of a withdrawn
//! mechanism at every use.
use super::*;

/// Local operations that select a mechanism without negotiating a group
/// requirement. Inspecting state, declining, and removing remain available.
pub(super) async fn local(context: &DispatchContext, request: &Request) -> Result<()> {
    use rtk_api::dto::EnrollLink;
    let mechanism = match request {
        Request::Confirm(_) | Request::BridgeConfirm(_) => "ceremony.cli",
        Request::ConsentBridgeOptIn(_) => "consent.bridge-opt-in",
        Request::ConsentReplace(_) | Request::ConsentLoosen(_) | Request::ConsentPublish(_) => {
            "consent.manifest"
        }
        Request::ConsentBrokerFilter(input) if !input.rules.is_empty() => "consent.manifest",
        Request::GatewayStart(_) | Request::GatewayExamine(_) => "reach.r1",
        Request::SecretReserve(_) => "secret.budget.sequenced",
        Request::Enroll(input)
            if matches!(
                input.link.as_ref(),
                Some(EnrollLink::DeviceCode | EnrollLink::PollDeviceCode { .. })
            ) =>
        {
            "identity.device-code"
        }
        _ => return Ok(()),
    };
    // A device starting enrollment may not yet have an endpoint or policy.
    if let Some(runtime) = &context.endpoint {
        runtime
            .endpoint()
            .require_mechanism(mechanism)
            .await
            .map_err(domain)?;
    }
    Ok(())
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let Request::CapabilityWithdraw(input) = request else {
        return Err(Error::malformed("withdrawal operation mismatch"));
    };
    let endpoint = context.endpoint()?;
    let statement = input
        .statement
        .decode()
        .map_err(|_| Error::malformed("withdrawal statement"))?;
    let capability = statement.statement.capability.clone();
    let newly_withdrawn = endpoint
        .endpoint()
        .withdraw_capability(statement)
        .await
        .map_err(domain)?;
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    if capability.as_str() == "webhook.ping" {
        // The local decision is durable even if disconnected. A repeat, or
        // the webhook worker after reconnect, finishes stopping delivery.
        endpoint
            .sequencer()
            .await?
            .retire_withdrawn_pings()
            .await
            .map_err(domain)?;
    }
    crate::api::completed(
        operation,
        rtk_api::dto::CapabilityWithdrawView {
            capability,
            newly_withdrawn,
        },
    )
}

/// The mechanisms one use of a secret clause relies on: a bound use its adapter and S2 bound
/// use, a contained use S2 contained use (§23.4, §7.11).
pub(crate) fn use_mechanisms(
    form: &rtk_secrets::policy::UseForm,
    budget: rtk_secrets::budget::BudgetMode,
) -> Result<Vec<rtk_types::capabilities::CapabilityId>> {
    use rtk_secrets::policy::UseForm;
    let named = |id: &str| {
        id.parse()
            .map_err(|_| Error::malformed("capability identifier"))
    };
    let mut ids = match form {
        UseForm::Bound { adapter, .. } => vec![
            named("secret.s2.bound")?,
            rtk_policy::adapter_capability(adapter).map_err(domain)?,
        ],
        UseForm::Contained { .. } => vec![named("secret.s2.contained")?],
        UseForm::Veiled { .. } | UseForm::VeiledAt { .. } => Vec::new(),
    };
    use rtk_secrets::budget::BudgetMode;
    match budget {
        BudgetMode::Partitioned => ids.push(named("secret.budget.partitioned")?),
        BudgetMode::Sequenced => ids.push(named("secret.budget.sequenced")?),
        BudgetMode::None => {}
    }
    Ok(ids)
}
