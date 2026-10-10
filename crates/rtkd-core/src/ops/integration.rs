use super::*;

/// Dispatch requests that need broker-owned integration services.
///
/// The endpoint does not own the authority journal, broker directory, bridge store, or gateway
/// process. A request cannot be reported as completed until the corresponding service is present.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("integration operation mismatch"));
    }

    match request {
        Request::DirectorySearch(request) => {
            if operation != OperationId::DirectorySearch {
                return Err(Error::malformed("integration operation mismatch"));
            }
            context.endpoint()?;
            // Validate the presentation cursor even though the broker-backed directory is not
            // assembled here. A malformed cursor must not silently become a first-page read.
            super::thread::offset(&request.page)?;
            unavailable(operation, "directory service assembly")
        }
        Request::WebhookRegister(_)
        | Request::WebhookGet(_)
        | Request::WebhookList(_)
        | Request::WebhookRemove(_)
        | Request::WebhookVerify(_)
        | Request::WebhookRotate(_)
        | Request::WebhookRedrive(_)
        | Request::BridgeAttach(_)
        | Request::BridgeDetach(_)
        | Request::BridgeList(_)
        | Request::BridgeLink(_)
        | Request::BridgeConfirm(_)
        | Request::NotifyAdd(_)
        | Request::NotifyRemove(_)
        | Request::NotifyList(_) => {
            let (outcome, reason) = match operation {
                OperationId::WebhookRegister
                | OperationId::WebhookGet
                | OperationId::WebhookList
                | OperationId::WebhookRemove
                | OperationId::WebhookVerify
                | OperationId::WebhookRotate
                | OperationId::WebhookRedrive => (
                    Outcome::TargetUnavailable,
                    "webhook registration service assembly",
                ),
                OperationId::BridgeAttach
                | OperationId::BridgeDetach
                | OperationId::BridgeList
                | OperationId::BridgeLink
                | OperationId::BridgeConfirm => (
                    Outcome::CapabilityAbsent,
                    "bridge milestone not present in this build",
                ),
                OperationId::NotifyAdd | OperationId::NotifyRemove | OperationId::NotifyList => (
                    Outcome::CapabilityAbsent,
                    "notify milestone not present in this build",
                ),
                _ => return Err(Error::malformed("integration operation mismatch")),
            };
            crate::api::reported(operation, outcome, None, Some(reason))
        }
        _ => Err(Error::malformed("integration operation mismatch")),
    }
}
