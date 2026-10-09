use super::*;

fn governance_refused(operation: OperationId, outcome: Outcome) -> Result<Value> {
    crate::api::reported(operation, outcome, None, None)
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
                    return governance_refused(operation, Outcome::PolicyDenied);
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
        (OperationId::Approve, Request::Approve(input)) => {
            // The machine path can only carry a proposal forward. A signed approval is
            // produced by the endpoint after the separate ceremony confirmation; accepting an
            // arbitrary JSON boolean or detached approval here would bypass that authority.
            endpoint
                .endpoint()
                .proposal(input.proposal)
                .await
                .map_err(domain)?;
            if let Some(approval) = input.approval {
                // Decode the canonical artifact so malformed RCE never reaches the SDK seam.
                let _: rtk_proto::Signed<rtk_proto::Approval> = approval
                    .decode()
                    .map_err(|_| Error::malformed("approval"))?;
            }
            crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(input.proposal),
                None,
            )
        }
        (OperationId::Confirm, Request::Confirm(input)) => {
            let Some(confirmation) = input.confirmation else {
                endpoint
                    .endpoint()
                    .proposal(input.proposal)
                    .await
                    .map_err(domain)?;
                return crate::api::reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(input.proposal),
                    None,
                );
            };
            let confirmation = confirmation
                .decode()
                .map_err(|_| Error::malformed("ceremony confirmation"))?;
            endpoint
                .endpoint()
                .approve_with_ceremony(input.proposal, confirmation)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::RoleList, Request::RoleList(input)) => {
            let spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.endpoint().spaces().await.map_err(domain)?,
            };
            let mut roles = Vec::new();
            for space in spaces {
                let view = endpoint
                    .endpoint()
                    .authority_view(space, endpoint.principal())
                    .await
                    .map_err(domain)?;
                roles.push(role_view(space, "default", view));
            }
            crate::api::completed(operation, super::thread::page(roles, &input)?)
        }
        (OperationId::RoleGet, Request::RoleGet(input)) => {
            let view = endpoint
                .endpoint()
                .authority_view(input.space, endpoint.principal())
                .await
                .map_err(domain)?;
            crate::api::completed(operation, role_view(input.space, &input.role, view))
        }
        (OperationId::GrantIssue, Request::GrantIssue(input)) => {
            if input.principal != endpoint.principal() {
                return crate::api::reported(operation, Outcome::NotAdmitted, None, None);
            }
            let now = endpoint.endpoint().now();
            if input.expiry <= now {
                return crate::api::reported(operation, Outcome::PolicyDenied, None, None);
            }
            let rights = input.rights.iter().cloned().collect();
            let capability = endpoint
                .endpoint()
                .grant_capability(
                    input.space,
                    endpoint.endpoint().device_key(),
                    rights,
                    input.expiry.saturating_since(now),
                )
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::GrantView {
                    principal: input.principal,
                    rights: input.rights,
                    expiry: input.expiry,
                    capability_ref: rtk_api::dto::Rce::new(&capability)
                        .map_err(|_| Error::malformed("capability reference"))?,
                },
            )
        }
        (OperationId::ConsentList, Request::ConsentList(input)) => {
            let Some(manifest) = endpoint
                .endpoint()
                .consent_manifest(input.principal)
                .await
                .map_err(domain)?
            else {
                return crate::api::reported(operation, Outcome::NotFound, None, None);
            };
            // The endpoint currently stores the principal projection globally. A requested
            // space is therefore an authorization selector, not a second manifest store.
            let _ = input.space;
            crate::api::completed(
                operation,
                rtk_api::dto::ConsentView {
                    manifest: rtk_api::dto::Rce::new(&manifest)
                        .map_err(|_| Error::malformed("consent manifest"))?,
                },
            )
        }
        (OperationId::GrantList, Request::GrantList(input)) => crate::api::completed(
            operation,
            super::thread::page(Vec::<rtk_api::dto::GrantView>::new(), &input)?,
        ),
        (OperationId::Join, Request::Join(_)) => {
            governance_refused(operation, Outcome::NotAdmitted)
        }
        (OperationId::JoinApprove, Request::JoinApprove(_)) => {
            governance_refused(operation, Outcome::NotFound)
        }
        (OperationId::RoleCreate, Request::RoleCreate(_))
        | (OperationId::RoleEdit, Request::RoleEdit(_))
        | (OperationId::RoleReplaceAuthority, Request::RoleReplaceAuthority(_))
        | (OperationId::GrantRevoke, Request::GrantRevoke(_))
        | (OperationId::ConsentNarrow, Request::ConsentNarrow(_))
        | (OperationId::ConsentLoosen, Request::ConsentLoosen(_))
        | (OperationId::ConsentReplace, Request::ConsentReplace(_))
        | (OperationId::ConsentBridgeOptIn, Request::ConsentBridgeOptIn(_))
        | (OperationId::ConsentWithdraw, Request::ConsentWithdraw(_))
        | (OperationId::ConsentAnswer, Request::ConsentAnswer(_))
        | (OperationId::ConsentDerivativeRelax, Request::ConsentDerivativeRelax(_))
        | (OperationId::ControllerChange, Request::ControllerChange(_))
        | (OperationId::ControllerVeto, Request::ControllerVeto(_))
        | (OperationId::ControllerRevert, Request::ControllerRevert(_)) => {
            governance_refused(operation, Outcome::PolicyDenied)
        }
        _ => unavailable(operation, "governance operation mismatch"),
    }
}

fn role_view(
    space: rtk_types::SpaceId,
    role: &str,
    view: rtk_sdk::AuthorityView,
) -> rtk_api::dto::RoleView {
    rtk_api::dto::RoleView {
        space,
        role: role.to_owned(),
        version: view.generation,
        rights: view.rights.into_iter().collect(),
        parents: Vec::new(),
    }
}
