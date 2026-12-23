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
            resolve(context, runtime, &handle).await?.0
        }
    })
}

/// Whose a handle is, with its canonical form (§13.9): what this endpoint knows already, the local
/// authority of the installation, or the log.
async fn resolve(
    context: &DispatchContext,
    runtime: &Arc<EndpointRuntime>,
    handle: &str,
) -> Result<(rtk_types::PrincipalId, String)> {
    let endpoint = runtime.endpoint();
    let canonical = rtk_identity::normalize_handle(handle)
        .map_err(domain)?
        .as_str();
    let local = canonical.ends_with("@local.invalid")
        && context
            .state_dir
            .join("identity-authority/configuration.rce")
            .try_exists()?;
    let known = if local {
        endpoint.resolve_known_handle(canonical.clone()).await
    } else {
        match (runtime.sequencer().await, runtime.kt_source().await) {
            (Ok(client), Some(kt)) => {
                endpoint
                    .resolve_handle(&client, &kt, canonical.clone())
                    .await
            }
            _ => endpoint.resolve_known_handle(canonical.clone()).await,
        }
    };
    let principal = match known {
        Ok(principal) => principal,
        Err(error) if local && error.outcome() == Outcome::TargetUnavailable => {
            let (authority, _) =
                crate::identity_authority::open(runtime, &context.state_dir).await?;
            match authority
                .resolve_handle(runtime.principal(), &canonical)
                .await
                .map_err(domain)?
            {
                rtk_authority::Resolution::Principal(principal) => principal,
                rtk_authority::Resolution::Retired { .. } => {
                    return Err(Error::refused(Outcome::HandleRetired, "retired handle"));
                }
                rtk_authority::Resolution::NotFound => {
                    return Err(Error::refused(Outcome::TargetUnavailable, "unknown handle"));
                }
            }
        }
        Err(error) => return Err(domain(error)),
    };
    Ok((principal, canonical))
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    match (operation, request) {
        (OperationId::HandleResolve, Request::HandleResolve(input)) => {
            let (principal, canonical) = resolve(&context, &runtime, &input.handle).await?;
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
            let handle = crate::identity_authority::handle(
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
            .await?;
            crate::api::completed(
                operation,
                rtk_api::dto::HandleResult {
                    principal: input.principal,
                    canonical_handle: handle,
                    card: None,
                },
            )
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
            let now = runtime.endpoint().now();
            if input.forward_until.is_some_and(|until| {
                until <= now || until > now.saturating_add(rtk_types::DurationMs::from_days(90))
            }) {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "handle forward lifetime",
                ));
            }
            let handle = crate::identity_authority::handle(
                &runtime,
                &context.state_dir,
                input.principal,
                rtk_authority::HandleAction::Rename {
                    principal: input.principal,
                    new_handle: new.as_str(),
                },
                Some(old.as_str()),
                input.forward_until,
            )
            .await?;
            crate::api::completed(
                operation,
                rtk_api::dto::HandleResult {
                    principal: input.principal,
                    canonical_handle: handle,
                    card: None,
                },
            )
        }
        _ => Err(Error::malformed("handle operation mismatch")),
    }
}
