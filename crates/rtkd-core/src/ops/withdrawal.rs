//! Signed withdrawal of broken mechanisms (PRD §23.4): the local API applies a release signer's
//! withdrawal statement through the SDK, and the secret use path refuses a use of a withdrawn
//! mechanism at every use.
use super::*;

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
#[cfg(all(target_os = "linux", feature = "egress-proxy"))]
pub(crate) fn use_mechanisms(
    form: &rtk_secrets::policy::UseForm,
) -> Result<Vec<rtk_types::capabilities::CapabilityId>> {
    use rtk_secrets::policy::UseForm;
    let named = |id: &str| {
        id.parse()
            .map_err(|_| Error::malformed("capability identifier"))
    };
    Ok(match form {
        UseForm::Bound { adapter, .. } => vec![
            named("secret.s2.bound")?,
            rtk_policy::adapter_capability(adapter).map_err(domain)?,
        ],
        UseForm::Contained { .. } => vec![named("secret.s2.contained")?],
        UseForm::Veiled { .. } | UseForm::VeiledAt { .. } => Vec::new(),
    })
}
