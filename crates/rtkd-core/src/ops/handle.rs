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
    if operation != OperationId::HandleResolve
        && !matches!(&request, Request::HandleSuccessor(input) if input.action == rtk_api::dto::SuccessorAction::Verify)
    {
        super::directory::require_controller(&context).await?;
    }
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
        (OperationId::HandleSuccessor, Request::HandleSuccessor(input)) => {
            let signer = if input.action == rtk_api::dto::SuccessorAction::Sign
                && ![input.from_principal, input.to_principal].contains(&runtime.principal())
            {
                let requested = match &input.proof {
                    Some(proof) if !proof.decode().map_err(domain)?.from_signatures.is_empty() => {
                        input.to_principal
                    }
                    _ => input.from_principal,
                };
                super::directory::subject(&context, Some(requested))
                    .await?
                    .0
            } else {
                runtime
            };
            successor(operation, &signer, input).await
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
                let (runtime, state) =
                    super::directory::subject(&context, Some(input.principal)).await?;
                crate::identity_authority::handle(
                    &runtime,
                    &state,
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
                let (runtime, _) =
                    super::directory::subject(&context, Some(input.principal)).await?;
                if local(&input.from) {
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
                let (runtime, state) = super::directory::subject(&context, Some(principal)).await?;
                crate::identity_authority::handle(
                    &runtime,
                    &state,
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

/// Two separately addressed principals sign a portable statement (§25 F4).
async fn successor(
    operation: OperationId,
    runtime: &EndpointRuntime,
    mut input: rtk_api::dto::SuccessorRequest,
) -> Result<Value> {
    use rtk_api::dto::{Rce, SuccessorAction, SuccessorView};
    use rtk_identity::{SignedSuccessorAttestation, SuccessorAttestation};
    let endpoint = runtime.endpoint();
    let now = endpoint.now();
    input.from = rtk_identity::normalize_handle(&input.from)
        .map_err(domain)?
        .as_str();
    input.to = rtk_identity::normalize_handle(&input.to)
        .map_err(domain)?
        .as_str();
    let kt = runtime.kt_reader().await?;
    let state = runtime.state_directory();
    let from = endpoint
        .successor_identity(
            &kt,
            state,
            &input.from,
            input.from_principal,
            input.action == SuccessorAction::Verify,
        )
        .await
        .map_err(domain)?;
    let to = endpoint
        .successor_identity(&kt, state, &input.to, input.to_principal, false)
        .await
        .map_err(domain)?;
    let proof = input
        .proof
        .take()
        .map(|proof| proof.decode())
        .transpose()
        .map_err(domain)?;
    let statement = SuccessorAttestation {
        from_principal: input.from_principal,
        from_org: from.org,
        from_handle: input.from.clone(),
        to_principal: input.to_principal,
        to_org: to.org,
        to_handle: input.to.clone(),
        issued_at: proof
            .as_ref()
            .map_or(now, |proof| proof.statement.issued_at),
        expiry: input.expiry,
        forward_until: input.forward_until,
    };
    if proof
        .as_ref()
        .is_some_and(|proof| proof.statement != statement)
        || from.org == to.org
        || input.from_principal == input.to_principal
        || statement.issued_at > now
        || input.expiry <= now
        || input.forward_until.is_some_and(|until| {
            (input.action != SuccessorAction::Verify && until <= now)
                || until > input.expiry
                || until
                    > statement
                        .issued_at
                        .saturating_add(rtk_types::DurationMs::from_days(90))
        })
    {
        return Err(Error::denied("successor statement or lifetime"));
    }
    let mut signed = proof.unwrap_or(SignedSuccessorAttestation {
        statement,
        from_signatures: Vec::new(),
        to_signatures: Vec::new(),
    });
    if input.action == SuccessorAction::Sign {
        let set = endpoint.controller_set().await.map_err(domain)?;
        let key = runtime
            .controller_for(&set)?
            .ok_or_else(|| Error::denied("controller required"))?;
        if runtime.principal() == input.from_principal && from.controller_set.as_ref() == Some(&set)
        {
            signed.from_signatures =
                SignedSuccessorAttestation::sign_ed25519(signed.statement.clone(), &[&key], &[])
                    .map_err(domain)?
                    .from_signatures;
        } else if runtime.principal() == input.to_principal
            && to.controller_set.as_ref() == Some(&set)
        {
            signed.to_signatures =
                SignedSuccessorAttestation::sign_ed25519(signed.statement.clone(), &[], &[&key])
                    .map_err(domain)?
                    .to_signatures;
        } else {
            return Err(Error::denied("only a named controller may sign"));
        }
    }
    let verified = !signed.from_signatures.is_empty() && !signed.to_signatures.is_empty();
    if verified || input.action != SuccessorAction::Sign {
        signed
            .verify_credentials(
                &from,
                &to,
                &[],
                &[],
                now,
                now,
                rtk_types::defaults::KT_MAX_STALENESS,
                None,
            )
            .map_err(domain)?;
    }
    if input.action == SuccessorAction::Publish {
        let controllers = from
            .controller_set
            .as_ref()
            .ok_or_else(|| Error::denied("controller required"))?;
        crate::identity::publish_successor(runtime, &signed.statement, controllers).await?;
    }
    let status = if verified {
        "Verified successor statement"
    } else {
        "Awaiting the other controller"
    };
    let statement = format!(
        "{status}: {} ({}) to {} ({}). No authority or membership transfers.",
        input.from, input.from_principal, input.to, input.to_principal
    );
    input.proof = Some(Rce::new(&signed).map_err(domain)?);
    crate::api::completed(
        operation,
        SuccessorView {
            request: input,
            verified,
            statement,
        },
    )
}
