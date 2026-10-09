use super::*;

/// Dispatch the secret family through the endpoint/custodian boundary.
///
/// A handle explanation is the one secret operation assembled by the daemon today: it asks the
/// real custodian for its current, value-free panel. Unassembled service paths are unavailable
/// targets, not optional capabilities: the PRD does not gate them out of this build.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("secret operation mismatch"));
    }

    match request {
        Request::SecretGet(request) => {
            if operation != OperationId::SecretGet {
                return Err(Error::malformed("secret operation mismatch"));
            }
            explain(operation, request.handle, context).await
        }
        Request::SecretPut(_)
        | Request::SecretList(_)
        | Request::SecretUse(_)
        | Request::SecretRelay(_)
        | Request::SecretReserve(_)
        | Request::SecretPolicy(_)
        | Request::SecretRevoke(_)
        | Request::SecretReveal(_)
        | Request::Run(_) => {
            context.endpoint()?;
            let reason = match operation {
                OperationId::SecretPut => "secret ingest policy and creator handoff",
                OperationId::SecretList => "custodian handle inventory",
                OperationId::SecretUse => "secret gate passport and effect runner",
                OperationId::SecretRelay => "recipient custodian relay transport",
                OperationId::SecretReserve => "space sequencer spend register",
                OperationId::SecretPolicy => "controller policy ceremony",
                OperationId::SecretRevoke => "endpoint revocation journal",
                OperationId::SecretReveal => "separated ceremony channel",
                OperationId::Run => "custodian proxy lifecycle is not exposed by the managed peer",
                _ => return Err(Error::malformed("secret operation mismatch")),
            };
            unavailable(operation, reason)
        }
        _ => Err(Error::malformed("secret operation mismatch")),
    }
}

async fn explain(
    operation: OperationId,
    handle: rtk_types::SecretHandleId,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    // Check the endpoint and every managed peer before asking the child. This makes a missing or
    // restarted custodian fail closed; the endpoint never opens a custodian envelope itself.
    context.endpoint()?;
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    match custodian
        .gate(rtk_custodian::protocol::GateCall::Explain { handle })
        .await?
    {
        rtk_custodian::protocol::GateAnswer::Explained(explanation) => crate::api::completed(
            operation,
            rtk_api::dto::SecretView {
                handle: rtk_api::dto::Rce::new(&explanation.handle)
                    .map_err(|_| Error::malformed("secret handle"))?,
            },
        ),
        rtk_custodian::protocol::GateAnswer::Refused(outcome) => {
            crate::api::reported(operation, outcome, None, None)
        }
        _ => Err(Error::malformed("custodian handle reply")),
    }
}
