use super::*;
use rand_core::RngCore;
use std::time::Duration;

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
            if !endpoint
                .endpoint()
                .controller_activity()
                .await
                .map_err(domain)?
            {
                return crate::api::reported(operation, Outcome::NotFound, None, None);
            }
            let controller_set = endpoint.endpoint().controller_set().await.map_err(domain)?;
            let pending = endpoint
                .endpoint()
                .pending_controller_changes()
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::ControllerView {
                    controller_set: rtk_api::dto::Rce::new(&controller_set)
                        .map_err(|_| Error::malformed("controller set"))?,
                    pending,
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
            let holder = if input.principal == endpoint.principal() {
                endpoint.endpoint().device_key()
            } else {
                endpoint
                    .endpoint()
                    .member_device_key(input.space, input.principal)
                    .await
                    .map_err(domain)?
            };
            let capability = endpoint
                .endpoint()
                .issue_grant(
                    input.space,
                    input.principal,
                    holder,
                    input.rights.iter().cloned().collect(),
                    input.expiry,
                    input.thread,
                    input.request,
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
        (OperationId::Join, Request::Join(input)) => join(&endpoint, input).await,
        (OperationId::JoinApprove, Request::JoinApprove(input)) => {
            join_approve(&endpoint, input).await
        }
        (OperationId::RoleCreate, Request::RoleCreate(input)) => {
            role_write(&endpoint, operation, input, rtk_sdk::RoleMutation::Create).await
        }
        (OperationId::RoleEdit, Request::RoleEdit(input)) => {
            role_write(&endpoint, operation, input, rtk_sdk::RoleMutation::Edit).await
        }
        (OperationId::RoleReplaceAuthority, Request::RoleReplaceAuthority(input)) => {
            role_write(
                &endpoint,
                operation,
                input,
                rtk_sdk::RoleMutation::ReplaceAuthority,
            )
            .await
        }
        (OperationId::GrantRevoke, Request::GrantRevoke(input)) => {
            let capability = input
                .capability_ref
                .decode()
                .map_err(|_| Error::malformed("capability reference"))?;
            endpoint
                .endpoint()
                .revoke_grant(input.space, capability)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::ConsentNarrow, Request::ConsentNarrow(input)) => {
            let manifest = narrow_manifest(&endpoint, &input).await?;
            endpoint
                .endpoint()
                .narrow_consent(manifest)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::ConsentWithdraw, Request::ConsentWithdraw(input)) => {
            let manifest = narrow_manifest(&endpoint, &input).await?;
            endpoint
                .endpoint()
                .narrow_consent(manifest)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::ConsentLoosen, Request::ConsentLoosen(input))
        | (OperationId::ConsentReplace, Request::ConsentReplace(input))
        | (OperationId::ConsentBridgeOptIn, Request::ConsentBridgeOptIn(input))
        | (OperationId::ConsentAnswer, Request::ConsentAnswer(input))
        | (OperationId::ConsentDerivativeRelax, Request::ConsentDerivativeRelax(input))
        | (OperationId::ControllerChange, Request::ControllerChange(input))
        | (OperationId::ControllerVeto, Request::ControllerVeto(input))
        | (OperationId::ControllerRevert, Request::ControllerRevert(input)) => {
            let statement = input
                .statement
                .decode()
                .map_err(|_| Error::malformed("controller statement"))?;
            let result = endpoint
                .endpoint()
                .apply_controller_statement(statement)
                .await
                .map_err(domain)?;
            match result {
                rtk_sdk::ControllerWrite::Applied => {
                    context
                        .changes
                        .send_modify(|value| *value = value.wrapping_add(1));
                    crate::api::reported(operation, Outcome::DurablyQueued, None, None)
                }
                rtk_sdk::ControllerWrite::Pending(change) => crate::api::reported(
                    operation,
                    Outcome::DurablyQueued,
                    Some(rtk_types::ProposalId::from_bytes(
                        change.digest[..16]
                            .try_into()
                            .map_err(|_| Error::malformed("controller proposal"))?,
                    )),
                    None,
                ),
                rtk_sdk::ControllerWrite::Vetoed => {
                    crate::api::reported(operation, Outcome::DeclinedByRecipientPolicy, None, None)
                }
            }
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

async fn role_write(
    endpoint: &Arc<EndpointRuntime>,
    operation: OperationId,
    input: rtk_api::dto::RoleWriteRequest,
    mutation: rtk_sdk::RoleMutation,
) -> Result<Value> {
    let result = endpoint
        .endpoint()
        .write_role(
            input.space,
            input.role.clone(),
            input.if_generation,
            input.rights.iter().cloned().collect(),
            input.parents,
            input.expires,
            mutation,
        )
        .await
        .map_err(domain)?;
    crate::api::completed(
        operation,
        rtk_api::dto::RoleView {
            space: input.space,
            role: input.role,
            version: result.generation,
            rights: result.rights.into_iter().collect(),
            parents: Vec::new(),
        },
    )
}

async fn narrow_manifest(
    endpoint: &Arc<EndpointRuntime>,
    input: &rtk_api::dto::ConsentNarrowRequest,
) -> Result<rtk_proto::ConsentManifest> {
    let principal = endpoint.principal();
    let current = endpoint
        .endpoint()
        .consent_manifest(principal)
        .await
        .map_err(domain)?
        .map(|signed| signed.statement)
        .unwrap_or(rtk_proto::ConsentManifest {
            principal,
            version: 0,
            base_version: None,
            rules: Vec::new(),
            issued_at: endpoint.endpoint().now(),
        });
    if current.version != input.base_version {
        return Err(Error::refused(
            Outcome::PolicyInputStale,
            "consent generation",
        ));
    }
    let mut rules = current.rules.clone();
    for change in &input.changes {
        use rtk_api::dto::ConsentNarrowChange;
        match change {
            ConsentNarrowChange::AddDeny {
                subject,
                action,
                scope,
                bridge,
            } => rules.push(
                rtk_proto::ConsentRule::new(
                    subject.clone(),
                    *action,
                    rtk_proto::ConsentDecision::Deny,
                    None,
                    *scope,
                    None,
                    false,
                    bridge.clone(),
                    None,
                )
                .map_err(domain)?,
            ),
            ConsentNarrowChange::ChangeDecision { rule, decision } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                let decision = match decision {
                    rtk_api::dto::NarrowDecision::Ask => rtk_proto::ConsentDecision::Ask,
                    rtk_api::dto::NarrowDecision::Deny => rtk_proto::ConsentDecision::Deny,
                };
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    old.subject().clone(),
                    old.action(),
                    decision,
                    old.ceiling(),
                    old.scope(),
                    old.expiry(),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::LowerCeiling { rule, ceiling } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    old.subject().clone(),
                    old.action(),
                    old.decision(),
                    Some(old.ceiling().map_or(*ceiling, |old| old.min(*ceiling))),
                    old.scope(),
                    old.expiry(),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::ShortenExpiry { rule, expiry } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                let expiry = old.expiry().map_or(*expiry, |old| old.min(*expiry));
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    old.subject().clone(),
                    old.action(),
                    old.decision(),
                    old.ceiling(),
                    old.scope(),
                    Some(expiry),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::RestrictAllow {
                rule,
                subject,
                scope,
            } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                if old.decision() != rtk_proto::ConsentDecision::Allow {
                    return Err(Error::refused(Outcome::PolicyDenied, "consent restriction"));
                }
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    subject.clone().unwrap_or_else(|| old.subject().clone()),
                    old.action(),
                    old.decision(),
                    old.ceiling(),
                    scope.unwrap_or_else(|| old.scope()),
                    old.expiry(),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::WithdrawBridge { target, scope } => rules.push(
                rtk_proto::ConsentRule::new(
                    rtk_proto::ConsentSubject::ViaBridge,
                    rtk_proto::ConsentAction::Derivatives,
                    rtk_proto::ConsentDecision::Deny,
                    None,
                    *scope,
                    None,
                    false,
                    Some(target.clone()),
                    None,
                )
                .map_err(domain)?,
            ),
        }
    }
    Ok(rtk_proto::ConsentManifest {
        principal,
        version: current.version.saturating_add(1),
        base_version: Some(current.version),
        rules,
        issued_at: endpoint.endpoint().now(),
    })
}

async fn join(endpoint: &Arc<EndpointRuntime>, input: rtk_api::dto::JoinRequest) -> Result<Value> {
    let mut bytes = [0; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    let request = rtk_types::RequestId::from_bytes(bytes);
    let sealed = endpoint
        .endpoint()
        .prepare_join_request(input.space, request, input.note)
        .await
        .map_err(domain)?;
    let client = endpoint.sequencer().await?;
    client
        .join_request(
            input.space,
            request,
            sealed,
            None,
            None,
            Duration::from_secs(15),
        )
        .await
        .map_err(domain)?;
    let requester = endpoint.clone();
    let background = client.clone();
    tokio::spawn(async move {
        join_requester_flow(requester, background, input.space, request).await;
    });
    crate::api::completed(
        OperationId::Join,
        rtk_api::dto::RequestView {
            space: input.space,
            request,
            state: rtk_api::dto::RequestStateView::Submitted,
            deadline: endpoint
                .endpoint()
                .now()
                .saturating_add(rtk_types::DurationMs::from_days(14)),
            result: None,
            outcome: None,
            accepted: false,
        },
    )
}

async fn join_approve(
    endpoint: &Arc<EndpointRuntime>,
    input: rtk_api::dto::JoinDecisionRequest,
) -> Result<Value> {
    let info = endpoint
        .endpoint()
        .join_request_info(input.request)
        .await
        .map_err(domain)?;
    if !input.approve {
        let client = endpoint.sequencer().await?;
        let _ = client
            .join_request(
                info.space,
                info.request,
                Vec::new(),
                Some(rtk_codec::to_vec(&rtk_sdk::JoinHandoff::Declined).map_err(domain)?),
                Some(info.requester),
                Duration::from_secs(15),
            )
            .await
            .map_err(domain)?;
        return crate::api::reported(OperationId::JoinApprove, Outcome::DurablyQueued, None, None);
    }
    let handoff = endpoint
        .endpoint()
        .approve_join_request(info.request)
        .await
        .map_err(domain)?;
    let client = endpoint.sequencer().await?;
    client
        .join_request(
            info.space,
            info.request,
            Vec::new(),
            Some(rtk_codec::to_vec(&handoff).map_err(domain)?),
            Some(info.requester),
            Duration::from_secs(15),
        )
        .await
        .map_err(domain)?;
    let approver = endpoint.clone();
    let background = client.clone();
    tokio::spawn(async move {
        join_approver_flow(
            approver,
            background,
            info.space,
            info.request,
            info.requester,
        )
        .await;
    });
    crate::api::reported(OperationId::JoinApprove, Outcome::DurablyQueued, None, None)
}

async fn join_requester_flow(
    endpoint: Arc<EndpointRuntime>,
    client: Arc<rtk_sdk::BrokerClient>,
    space: rtk_types::SpaceId,
    request: rtk_types::RequestId,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let mut offer_sent = false;
    while tokio::time::Instant::now() < deadline {
        let Ok(Some(bytes)) = client
            .join_request(
                space,
                request,
                Vec::new(),
                None,
                None,
                Duration::from_secs(5),
            )
            .await
        else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !offer_sent {
            let Ok(rtk_sdk::JoinHandoff::Invitation(invitation)) = rtk_codec::from_slice(&bytes)
            else {
                return;
            };
            let Ok(rtk_sdk::JoinHandoff::Offer(offer)) =
                endpoint.endpoint().answer_join_invitation(invitation).await
            else {
                return;
            };
            let inviter = offer.invitation.statement.inviter;
            let Ok(encoded) = rtk_codec::to_vec(&rtk_sdk::JoinHandoff::Offer(offer)) else {
                return;
            };
            if client
                .join_request(
                    space,
                    request,
                    Vec::new(),
                    Some(encoded),
                    Some(inviter),
                    Duration::from_secs(15),
                )
                .await
                .is_err()
            {
                return;
            }
            offer_sent = true;
        } else {
            let Ok(rtk_sdk::JoinHandoff::Welcome(welcome)) = rtk_codec::from_slice(&bytes) else {
                return;
            };
            let _ = endpoint.endpoint().accept_join_welcome(welcome).await;
            return;
        }
    }
}

async fn join_approver_flow(
    endpoint: Arc<EndpointRuntime>,
    client: Arc<rtk_sdk::BrokerClient>,
    space: rtk_types::SpaceId,
    request: rtk_types::RequestId,
    requester: rtk_types::PrincipalId,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    while tokio::time::Instant::now() < deadline {
        let Ok(Some(bytes)) = client
            .join_request(
                space,
                request,
                Vec::new(),
                None,
                None,
                Duration::from_secs(5),
            )
            .await
        else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(rtk_sdk::JoinHandoff::Offer(offer)) = rtk_codec::from_slice(&bytes) else {
            return;
        };
        let Ok(pending) = endpoint.endpoint().admit_join_offer(offer).await else {
            return;
        };
        if client
            .wait_accepted(pending.commit, Duration::from_secs(30))
            .await
            .is_err()
        {
            return;
        }
        let Ok(welcome) = endpoint.endpoint().welcome(pending).await else {
            return;
        };
        let Ok(encoded) = rtk_codec::to_vec(&rtk_sdk::JoinHandoff::Welcome(welcome)) else {
            return;
        };
        let _ = client
            .join_request(
                space,
                request,
                Vec::new(),
                Some(encoded),
                Some(requester),
                Duration::from_secs(15),
            )
            .await;
        return;
    }
}
