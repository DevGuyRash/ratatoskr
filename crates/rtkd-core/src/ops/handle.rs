use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let identity = endpoint.endpoint().identity().await.map_err(domain)?;
    match (operation, request) {
        (OperationId::HandleResolve, Request::HandleResolve(input)) => {
            let Some(handle) = identity.credential.statement.handle else {
                return crate::api::reported(operation, Outcome::NotFound, None, None);
            };
            if handle != input.handle {
                return crate::api::reported(operation, Outcome::NotFound, None, None);
            }
            crate::api::completed(
                operation,
                rtk_api::dto::HandleResult {
                    principal: endpoint.principal(),
                    card: None,
                    canonical_handle: handle,
                },
            )
        }
        (OperationId::HandleIssue, Request::HandleIssue(_))
        | (OperationId::HandleRename, Request::HandleRename(_)) => {
            unavailable(operation, "identity authority handle namespace")
        }
        _ => unavailable(operation, "handle operation mismatch"),
    }
}
