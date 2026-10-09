use super::*;

fn governance_capability_absent(operation: OperationId, reason: &'static str) -> Result<Value> {
    crate::api::reported(operation, Outcome::CapabilityAbsent, None, Some(reason))
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::ProposalGet, Request::ProposalGet(input)) => {
            let rendered = endpoint
                .endpoint()
                .proposal(input.proposal)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::ProposalView {
                    proposal: rtk_api::dto::Rce::new(&rendered.proposal)
                        .map_err(|_| Error::malformed("proposal"))?,
                },
            )
        }
        (OperationId::ControllerGet, Request::ControllerGet(input)) => {
            if input.principal != endpoint.principal() {
                return crate::api::reported(operation, Outcome::NotVisible, None, None);
            }
            let identity = endpoint.endpoint().identity().await.map_err(domain)?;
            let Some(controller_set) = identity.credential.statement.controller_set else {
                return crate::api::reported(operation, Outcome::NotFound, None, None);
            };
            crate::api::completed(
                operation,
                rtk_api::dto::ControllerView {
                    controller_set: rtk_api::dto::Rce::new(&controller_set)
                        .map_err(|_| Error::malformed("controller set"))?,
                    pending: Vec::new(),
                },
            )
        }
        (OperationId::Andon, Request::Andon(input)) => {
            let scope = match input.scope {
                rtk_proto::AndonScope::Space => rtk_sdk::AndonScope::Space,
                rtk_proto::AndonScope::Principal(principal) => {
                    rtk_sdk::AndonScope::Principal(principal)
                }
                rtk_proto::AndonScope::Thread(_) => {
                    return governance_capability_absent(
                        operation,
                        "thread-scoped andon endpoint seam",
                    );
                }
            };
            let andon = match input.control {
                rtk_proto::AndonControl::PauseDispatch => rtk_sdk::Andon {
                    pause_dispatch: input.raised,
                    stop_execution: false,
                },
                rtk_proto::AndonControl::StopExecution => rtk_sdk::Andon {
                    pause_dispatch: false,
                    stop_execution: input.raised,
                },
            };
            endpoint
                .endpoint()
                .andon(input.space, scope, andon)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::Interrupt, Request::Interrupt(input)) => {
            let info = endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?;
            let mut compose = rtk_sdk::Compose::new(
                input.space,
                info.main_thread,
                rtk_proto::Payload::Interrupt(input.interrupt),
            );
            compose.wake = rtk_types::WakeLevel::Interrupt;
            endpoint.endpoint().send(compose).await.map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::RoleList, Request::RoleList(_))
        | (OperationId::RoleGet, Request::RoleGet(_))
        | (OperationId::RoleCreate, Request::RoleCreate(_))
        | (OperationId::RoleEdit, Request::RoleEdit(_))
        | (OperationId::RoleReplaceAuthority, Request::RoleReplaceAuthority(_))
        | (OperationId::GrantIssue, Request::GrantIssue(_))
        | (OperationId::GrantRevoke, Request::GrantRevoke(_))
        | (OperationId::GrantList, Request::GrantList(_))
        | (OperationId::ConsentList, Request::ConsentList(_))
        | (OperationId::ConsentNarrow, Request::ConsentNarrow(_))
        | (OperationId::ConsentLoosen, Request::ConsentLoosen(_))
        | (OperationId::ConsentReplace, Request::ConsentReplace(_))
        | (OperationId::ConsentBridgeOptIn, Request::ConsentBridgeOptIn(_))
        | (OperationId::ConsentWithdraw, Request::ConsentWithdraw(_))
        | (OperationId::ConsentAnswer, Request::ConsentAnswer(_))
        | (OperationId::ConsentDerivativeRelax, Request::ConsentDerivativeRelax(_))
        | (OperationId::ControllerChange, Request::ControllerChange(_))
        | (OperationId::ControllerVeto, Request::ControllerVeto(_))
        | (OperationId::ControllerRevert, Request::ControllerRevert(_))
        | (OperationId::Approve, Request::Approve(_))
        | (OperationId::Confirm, Request::Confirm(_))
        | (OperationId::Join, Request::Join(_))
        | (OperationId::JoinApprove, Request::JoinApprove(_)) => {
            governance_capability_absent(operation, "governance authority assembly")
        }
        _ => unavailable(operation, "governance operation mismatch"),
    }
}
