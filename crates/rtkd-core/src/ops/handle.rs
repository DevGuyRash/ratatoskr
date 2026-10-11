use super::*;
use rtk_sdk::identity_ops::IdentityDecision;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("handle operation mismatch"));
    }
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    match (operation, request) {
        (OperationId::HandleResolve, Request::HandleResolve(input)) => {
            let canonical = rtk_identity::normalize_handle(&input.handle)
                .map_err(domain)?
                .as_str();
            let principal = endpoint
                .resolve_known_handle(canonical.clone())
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::HandleResult {
                    principal,
                    card: None,
                    canonical_handle: canonical,
                },
            )
        }
        (OperationId::HandleIssue, Request::HandleIssue(input)) => {
            let handle = rtk_identity::normalize_handle(&input.handle)
                .map_err(domain)?
                .as_str();
            super::device::prepare(
                operation,
                endpoint,
                IdentityDecision::IssueHandle {
                    principal: input.principal,
                    handle,
                },
            )
            .await
        }
        (OperationId::HandleRename, Request::HandleRename(input)) => {
            let old = rtk_identity::normalize_handle(&input.from).map_err(domain)?;
            let new = rtk_identity::normalize_handle(&input.to).map_err(domain)?;
            if old.org != new.org || old.as_str() == new.as_str() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "handle rename namespace",
                ));
            }
            let now = endpoint.now();
            if input.forward_until.is_some_and(|until| {
                until <= now || until > now.saturating_add(rtk_types::DurationMs::from_days(90))
            }) {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "handle forward lifetime",
                ));
            }
            super::device::prepare(
                operation,
                endpoint,
                IdentityDecision::RenameHandle {
                    principal: input.principal,
                    from: old.as_str(),
                    to: new.as_str(),
                    forward_until: input.forward_until,
                },
            )
            .await
        }
        _ => Err(Error::malformed("handle operation mismatch")),
    }
}
