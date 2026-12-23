use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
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
            let handle = if local(&new.as_str()) {
                crate::identity_authority::handle(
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
                .await?
            } else {
                crate::identity::give_handle(
                    &runtime,
                    input.principal,
                    new.as_str(),
                    Some((old.as_str(), input.forward_until)),
                )
                .await?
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
        _ => Err(Error::malformed("handle operation mismatch")),
    }
}

/// Whether `canonical` is a name of an installation without a domain, which its own daemon keeps.
fn local(canonical: &str) -> bool {
    canonical.ends_with("@local.invalid")
}

/// The principal a normalized handle names: from the KT facts held here, for a name of an
/// installation without a domain from its own daemon, and else from the log of the attached
/// broker.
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
            let (authority, _) = crate::identity_authority::open(runtime, state_dir).await?;
            match authority
                .resolve_handle(runtime.principal(), canonical)
                .await
                .map_err(domain)?
            {
                rtk_authority::Resolution::Principal(principal) => Ok(principal),
                rtk_authority::Resolution::Retired { .. } => {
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
            ) && !local(canonical) =>
        {
            let source = runtime.kt_reader().await?;
            runtime
                .endpoint()
                .resolve_handle(&source, canonical)
                .await
                .map_err(domain)
        }
        Err(error) => Err(domain(error)),
    }
}
