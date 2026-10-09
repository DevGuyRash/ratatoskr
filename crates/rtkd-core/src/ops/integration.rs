use super::*;

/// Dispatch registrations through the daemon's assembled integration surfaces.
///
/// The lower-level webhook, bridge and call crates deliberately do not own endpoint persistence,
/// authority or registration journals. Until those services are assembled by the daemon, a
/// mutation is a typed capability refusal. Directory search is still meaningful locally: the
/// directory lists only deliberately published cards, and this endpoint has no published-card
/// index, so an authorized search returns an empty page rather than inventing a card or reporting a
/// transport failure.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("integration operation mismatch"));
    }

    match request {
        Request::DirectorySearch(_request) => {
            if operation != OperationId::DirectorySearch {
                return Err(Error::malformed("integration operation mismatch"));
            }
            context.endpoint()?;
            // Published directory cards are an explicit opt-in. No card index is assembled in
            // this daemon, so the only truthful result is the empty authorized page.
            crate::api::completed(
                operation,
                rtk_api::dto::Page::<rtk_api::dto::CardResult> {
                    items: Vec::new(),
                    next_cursor: None,
                },
            )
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
        | Request::GatewayStart(_)
        | Request::GatewayStatus(_)
        | Request::GatewayStop(_)
        | Request::DelegateCreate(_)
        | Request::DelegateRevoke(_)
        | Request::NotifyAdd(_)
        | Request::NotifyRemove(_)
        | Request::NotifyList(_) => {
            let reason = match operation {
                OperationId::WebhookRegister
                | OperationId::WebhookGet
                | OperationId::WebhookList
                | OperationId::WebhookRemove
                | OperationId::WebhookVerify
                | OperationId::WebhookRotate
                | OperationId::WebhookRedrive => "webhook registration service",
                OperationId::BridgeAttach
                | OperationId::BridgeDetach
                | OperationId::BridgeList
                | OperationId::BridgeLink
                | OperationId::BridgeConfirm => "bridge service",
                OperationId::GatewayStart
                | OperationId::GatewayStatus
                | OperationId::GatewayStop
                | OperationId::DelegateCreate
                | OperationId::DelegateRevoke => "reference gateway service",
                OperationId::NotifyAdd | OperationId::NotifyRemove | OperationId::NotifyList => {
                    "notification bridge service"
                }
                _ => return Err(Error::malformed("integration operation mismatch")),
            };
            crate::api::reported(operation, Outcome::CapabilityAbsent, None, Some(reason))
        }
        _ => Err(Error::malformed("integration operation mismatch")),
    }
}
