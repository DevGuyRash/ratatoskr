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
        Request::ConsentReplace(_)
        | Request::ConsentLoosen(_)
        | Request::ConsentNarrow(_)
        | Request::ConsentPublish(_) => "consent.manifest",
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
        retire_pings(&endpoint).await?;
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

/// The broker sends and retries pings independently of the endpoint. Its
/// final check reads RegistrationRemoved, including after broker recovery.
/// Use the authority journal even if the sealed declaration already burned.
/// Inspect distinguishes pings from other owners of the same journal kind.
async fn retire_pings(runtime: &EndpointRuntime) -> Result<()> {
    use rtk_broker::wire::{
        PingHook, PingHookAction, PingHookStatus, WebhookRemove, WebhookRemoved,
    };
    use rtk_proto::{AuthorityEvent, RegistrationKind};
    const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
    let spaces = runtime.endpoint().spaces().await.map_err(domain)?;
    if spaces.is_empty() {
        return Ok(());
    }
    let client = runtime.sequencer().await?;
    let mut failure = None;
    for space in spaces {
        let events = match super::diagnostics::authority_pages(
            &client,
            rtk_proto::Scope::Space(space),
        )
        .await
        {
            Ok(events) => events,
            Err(error) => {
                failure = Some(error);
                continue;
            }
        };
        let mut owned = std::collections::BTreeSet::new();
        for (_, event) in events {
            match event {
                Some(AuthorityEvent::RegistrationDeclared {
                    registration,
                    registrant,
                    kind: RegistrationKind::Webhook,
                    ..
                }) if registrant == runtime.principal() => {
                    owned.insert(registration);
                }
                Some(AuthorityEvent::RegistrationRemoved { registration, .. }) => {
                    owned.remove(&registration);
                }
                _ => {}
            }
        }
        for registration in owned {
            let inspect = PingHook {
                space,
                action: PingHookAction::Inspect(registration),
            };
            match client.request::<_, PingHookStatus>(&inspect, WAIT).await {
                Ok(_) => {}
                Err(error) if error.outcome() == Outcome::NotFound => continue,
                Err(error) => {
                    failure = Some(domain(error));
                    continue;
                }
            }
            if let Err(error) = client
                .request::<_, WebhookRemoved>(
                    &WebhookRemove {
                        space,
                        registration,
                    },
                    WAIT,
                )
                .await
            {
                failure = Some(domain(error));
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

#[cfg(feature = "notify")]
pub(crate) async fn reconcile_pings(context: &DispatchContext) -> Result<bool> {
    let runtime = context.endpoint()?;
    if !runtime
        .endpoint()
        .withdrawals()
        .await
        .map_err(domain)?
        .iter()
        .any(|statement| statement.statement.capability.as_str() == "webhook.ping")
    {
        return Ok(false);
    }
    retire_pings(&runtime).await?;
    Ok(true)
}
