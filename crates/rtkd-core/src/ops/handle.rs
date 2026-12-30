use super::*;

/// The principal a target names.
pub(super) async fn target(
    context: &DispatchContext,
    runtime: &Arc<EndpointRuntime>,
    target: rtk_api::dto::PrincipalTarget,
) -> Result<rtk_types::PrincipalId> {
    Ok(match target {
        rtk_api::dto::PrincipalTarget::Id { principal } => principal,
        rtk_api::dto::PrincipalTarget::Handle { handle } => {
            // A name without an `@` is what its user calls an agent of this installation.
            if crate::api::valid_agent_name(&handle) {
                return context.agents.principal_named(&handle).await?.ok_or_else(|| {
                    Error::refused(
                        Outcome::NotFound,
                        "no agent of this installation has that name: give a principal ID, a handle such as name@example.org, or the NAME of `rtk up --agent NAME`",
                    )
                });
            }
            let canonical = rtk_identity::normalize_handle(&handle)
                .map_err(domain)?
                .as_str();
            resolve(runtime, &context.state_dir, &canonical).await?
        }
    })
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    match (operation, request) {
        (OperationId::HandleResolve, Request::HandleResolve(input)) => {
            let canonical = rtk_identity::normalize_handle(&input.handle)
                .map_err(domain)?
                .as_str();
            let principal = resolve(&runtime, &context.state_dir, &canonical).await?;
            crate::api::completed(
                operation,
                rtk_api::dto::HandleResult {
                    principal,
                    card: None,
                    canonical_handle: canonical,
                },
            )
        }
        (OperationId::HandleReserve, Request::HandleReserve(input)) => {
            crate::identity::org_authority(&runtime)
                .await
                .map_err(|_| {
                    Error::refused(
                        Outcome::NotAdmitted,
                        "only the organization operator can reserve names",
                    )
                })?;
            let handle = runtime
                .endpoint()
                .reserve_handle(input.handle)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, rtk_api::dto::HandleRequest { handle })
        }
        (OperationId::HandleIssue, Request::HandleIssue(input)) => {
            let handle = rtk_identity::normalize_handle(&input.handle)
                .map_err(domain)?
                .as_str();
            let handle = if local(&handle) {
                crate::identity_authority::handle(
                    &runtime,
                    &context.state_dir,
                    input.principal,
                    rtk_authority::HandleAction::Issue {
                        principal: input.principal,
                        handle,
                    },
                    None,
                    None,
                )
                .await?
            } else {
                crate::identity::give_handle(&runtime, input.principal, handle, None).await?
            };
            crate::api::completed(
                operation,
                rtk_api::dto::HandleResult {
                    principal: input.principal,
                    canonical_handle: handle,
                    card: None,
                },
            )
        }
        (OperationId::HandleApprove, Request::HandleApprove(mut input))
        | (OperationId::HandleRename, Request::HandleRename(mut input)) => {
            let old = rtk_identity::normalize_handle(&input.from).map_err(domain)?;
            let new = rtk_identity::normalize_handle(&input.to).map_err(domain)?;
            if old.org != new.org || old.as_str() == new.as_str() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "handle rename namespace",
                ));
            }
            let now = runtime.endpoint().now();
            if input.forward_until.is_some_and(|until| {
                until <= now || until > now.saturating_add(rtk_types::DurationMs::from_days(90))
            }) {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "handle forward lifetime",
                ));
            }
            input.from = old.as_str();
            input.to = new.as_str();
            if operation == OperationId::HandleApprove {
                if input.principal != runtime.principal() || local(&input.from) {
                    return Err(Error::denied("only the named domain member can approve"));
                }
                let set = runtime.endpoint().controller_set().await.map_err(domain)?;
                let key = runtime
                    .controller_for(&set)?
                    .ok_or_else(|| Error::denied("controller required"))?;
                input.approval = None;
                let signature = key.sign(crate::identity::RENAME, &input).map_err(domain)?;
                input.approval = Some(
                    rtk_api::dto::Rce::new(&rtk_proto::ControllerSignature::Ed25519(signature))
                        .map_err(domain)?,
                );
                return crate::api::completed(operation, input);
            }
            let principal = input.principal;
            let handle = if local(&new.as_str()) {
                crate::identity_authority::handle(
                    &runtime,
                    &context.state_dir,
                    input.principal,
                    rtk_authority::HandleAction::Rename {
                        principal,
                        new_handle: new.as_str(),
                    },
                    Some(old.as_str()),
                    input.forward_until,
                )
                .await?
            } else {
                crate::identity::give_handle(&runtime, input.principal, new.as_str(), Some(input))
                    .await?
            };
            crate::api::completed(
                operation,
                rtk_api::dto::HandleResult {
                    principal,
                    canonical_handle: handle,
                    card: None,
                },
            )
        }
        _ => Err(Error::malformed("handle operation mismatch")),
    }
}

/// Whether `canonical` is a name of an installation without a domain, which its own daemon keeps.
fn local(canonical: &str) -> bool {
    canonical.ends_with("@local.invalid")
}

/// The principal a normalized handle names: from the KT facts held here, for a name of the org this
/// daemon is the authority of from that authority, and for anybody else's from the log (§13.9).
pub(super) async fn resolve(
    runtime: &Arc<EndpointRuntime>,
    state_dir: &std::path::Path,
    canonical: &str,
) -> Result<rtk_types::PrincipalId> {
    match runtime
        .endpoint()
        .resolve_known_handle(canonical.to_owned())
        .await
    {
        Ok(principal) => Ok(principal),
        Err(error)
            if error.outcome() == Outcome::TargetUnavailable
                && local(canonical)
                && state_dir
                    .join("identity-authority/configuration.rce")
                    .try_exists()? =>
        {
            let authority = crate::identity_authority::open(runtime, state_dir).await?;
            match authority
                .resolve_handle(runtime.principal(), canonical)
                .await
                .map_err(domain)?
            {
                rtk_authority::Resolution::Principal(principal) => Ok(principal),
                rtk_authority::Resolution::Retired {
                    forward: Some(target),
                } => Err(domain(rtk_sdk::SdkError::HandleForward {
                    principal: target.principal,
                    org: target.org,
                    until: target.until,
                })),
                rtk_authority::Resolution::Retired { forward: None } => {
                    Err(Error::refused(Outcome::HandleRetired, "retired handle"))
                }
                rtk_authority::Resolution::NotFound => {
                    Err(Error::refused(Outcome::TargetUnavailable, "unknown handle"))
                }
            }
        }
        Err(error)
            if matches!(
                error.outcome(),
                Outcome::TargetUnavailable | Outcome::PolicyInputStale
            ) =>
        {
            let offline = "this machine is not connected to its server at the moment, so it cannot look the name up: try again shortly";
            let unavailable = |reason| Error::refused(Outcome::TargetUnavailable, reason);
            let client = runtime
                .sequencer()
                .await
                .map_err(|_| unavailable(offline))?;
            let kt = runtime
                .kt_reader()
                .await
                .map_err(|_| unavailable(offline))?;
            runtime
                .endpoint()
                .resolve_handle(&client, &kt, state_dir, canonical.to_owned())
                .await
                .map_err(|error| match error.outcome() {
                    Outcome::TargetUnavailable => unavailable(
                        "nobody has this name, or whoever has it was not online with it yet: ask them to start their daemon, and try again",
                    ),
                    _ => domain(error),
                })
        }
        Err(error) => Err(domain(error)),
    }
}
