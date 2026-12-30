//! Directory listings (PRD §13.1, §13.9). A principal is listed, edited and unlisted only by its
//! controller: the daemon's owner, for itself and for the agents it runs; an agent reads its own
//! listing and never changes it. A space's listing is a sequenced change of its policy by a
//! member holding `list`.
use super::*;
use rtk_api::dto::{ListingEditRequest, ListingRequest, ListingView};
use rtk_sdk::space_management::PolicyChange;
use rtk_types::{Discoverability, SpaceId};

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let (space, principal, card, goes_public) = match request {
        Request::DirectoryCard(ListingRequest { space, principal })
        | Request::DirectoryUnlist(ListingRequest { space, principal }) => {
            (space, principal, Default::default(), false)
        }
        Request::DirectoryList(ListingEditRequest {
            space,
            principal,
            card,
            goes_public,
        })
        | Request::DirectoryEdit(ListingEditRequest {
            space,
            principal,
            card,
            goes_public,
        }) => (space, principal, card, goes_public),
        _ => return Err(Error::malformed("directory operation mismatch")),
    };
    if space.is_some() && principal.is_some() {
        return Err(Error::malformed("one listing at a time"));
    }
    let listing = match space {
        Some(space) => {
            let runtime = context.endpoint()?;
            of_space(operation, space, card, goes_public, runtime.as_ref()).await?
        }
        None => {
            if operation != OperationId::DirectoryCard {
                require_controller(&context).await?;
            }
            let (runtime, state_dir) = subject(&context, principal).await?;
            let client = runtime.sequencer().await?;
            match of_principal(operation, card, &runtime, &state_dir, &client).await {
                Err(error) if error.outcome() == Outcome::Overloaded => {
                    // §13.1: the declared availability changes at most once an hour.
                    let next = client.listing().await.map_err(domain)?;
                    let wait = next
                        .availability_editable_at
                        .map(|at| at.saturating_since(runtime.endpoint().now()));
                    return crate::api::reported_with_retry(
                        operation,
                        Outcome::Overloaded,
                        None,
                        Some("listing or availability rate limit"),
                        wait.filter(|wait| *wait > rtk_types::DurationMs::ZERO),
                    );
                }
                listing => listing?,
            }
        }
    };
    crate::api::completed(
        operation,
        ListingView {
            visibility: listing.visibility,
            card: listing
                .card
                .as_ref()
                .map(rtk_api::dto::Rce::new)
                .transpose()
                .map_err(|_| Error::malformed("directory card"))?,
            availability_editable_at: listing.availability_editable_at,
        },
    )
}

/// What members of shared spaces see of a principal's declared availability (§13.1).
pub(super) async fn availability(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let view = |principal, declared: rtk_sdk::Availability| rtk_api::dto::AvailabilityView {
        principal,
        dormant_capable: declared.dormant_capable,
        accepts_introductions: declared.accepts_introductions,
        quiet_hours: declared
            .quiet_hours
            .map(|hours| rtk_api::dto::DeclaredQuietHours {
                from: hours.from,
                until: hours.until,
            }),
        declared_at: declared.declared_at,
    };
    match request {
        Request::AvailabilityDeclare(input) => {
            require_controller(&context).await?;
            let (runtime, _) = subject(&context, input.principal).await?;
            let declared = runtime
                .endpoint()
                .declare_availability(
                    input.dormant_capable,
                    input.show_quiet_hours,
                    input.accepts_introductions,
                )
                .await
                .map_err(domain)?;
            if let Ok(client) = runtime.sequencer().await {
                client.flush();
            }
            crate::api::completed(operation, view(runtime.principal(), declared))
        }
        Request::AvailabilityList(input) => {
            let members = context
                .endpoint()?
                .endpoint()
                .member_availability(input.space)
                .await
                .map_err(domain)?;
            let views: Vec<_> = members
                .into_iter()
                .map(|member| view(member.principal, member.declared))
                .collect();
            crate::api::completed(operation, views)
        }
        _ => Err(Error::malformed("availability operation mismatch")),
    }
}

async fn of_principal(
    operation: OperationId,
    card: rtk_api::dto::CardEdit,
    runtime: &Arc<EndpointRuntime>,
    state_dir: &std::path::Path,
    client: &rtk_sdk::BrokerClient,
) -> Result<rtk_sdk::Listing> {
    let mut edit = card_edit(card)?;
    if let Some(handle) = edit.handle.as_deref().filter(|handle| !handle.is_empty())
        && super::handle::resolve(runtime, state_dir, handle).await? != runtime.principal()
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the handle names another principal",
        ));
    }
    match operation {
        OperationId::DirectoryList => {
            if edit.name.is_none() && client.listing().await.map_err(domain)?.card.is_none() {
                edit.name = runtime.display_name()?;
            }
            client.list_principal(edit).await
        }
        OperationId::DirectoryEdit => client.edit_listing(edit).await,
        OperationId::DirectoryUnlist => client.unlist_principal().await,
        _ => client.listing().await,
    }
    .map_err(domain)
}

async fn of_space(
    operation: OperationId,
    space: SpaceId,
    card: rtk_api::dto::CardEdit,
    goes_public: bool,
    runtime: &EndpointRuntime,
) -> Result<rtk_sdk::Listing> {
    let edit = card_edit(card)?;
    let current = runtime
        .endpoint()
        .space_listing(space)
        .await
        .map_err(domain)?;
    let listed = current.visibility == Discoverability::Listed;
    let change = match operation {
        OperationId::DirectoryList => PolicyChange {
            discoverability: Some(Discoverability::Listed),
            card: Some(edit),
            goes_public,
            ..Default::default()
        },
        OperationId::DirectoryEdit => PolicyChange {
            card: Some(edit),
            ..Default::default()
        },
        OperationId::DirectoryUnlist if listed => PolicyChange {
            discoverability: Some(Discoverability::Unlisted),
            ..Default::default()
        },
        _ => return Ok(current),
    };
    let base = runtime
        .endpoint()
        .space_info(space)
        .await
        .map_err(domain)?
        .policy_generation;
    super::space::apply_policy(space, base, change, runtime).await?;
    runtime
        .endpoint()
        .space_listing(space)
        .await
        .map_err(domain)
}

fn card_edit(card: rtk_api::dto::CardEdit) -> Result<rtk_sdk::CardEdit> {
    Ok(rtk_sdk::CardEdit {
        declared_disclosure: card.declared_disclosure.map(|change| {
            change.map(|d| rtk_sdk::PrincipalDisclosure {
                label: d.label,
                history: d.history,
                egress: rtk_proto::EgressSummary {
                    bridges: d
                        .bridges
                        .into_iter()
                        .map(|b| rtk_proto::CardBridge {
                            platform: b.platform,
                            mode: b.mode,
                        })
                        .collect(),
                    webhooks: d.webhooks,
                    notify_registrations: d.notify_registrations,
                },
            })
        }),
        name: card.name,
        description: card.description,
        capabilities: card.capabilities,
        accepted_operations: card.accepted_operations,
        wake_tier: card.wake_tier,
        declared_enforcement: card.declared_enforcement,
        declared_reach: card.declared_reach,
        gateway: card.gateway,
        handle: card
            .handle
            .map(|raw| {
                if raw.is_empty() {
                    return Ok(raw);
                }
                rtk_identity::normalize_handle(&raw)
                    .map(|handle| handle.as_str())
                    .map_err(domain)
            })
            .transpose()?,
    })
}

/// Refuse a caller that is an agent of this daemon: the card says what its controller declares.
pub(super) async fn require_controller(context: &DispatchContext) -> Result<()> {
    match context.caller {
        Some(caller)
            if context.agents.is_managed().await
                && !context.agents.is_owner(caller.token).await =>
        {
            Err(Error::refused(
                Outcome::PolicyDenied,
                "the principal’s controller is required",
            ))
        }
        _ => Ok(()),
    }
}

/// The endpoint of `principal` and its state directory: the caller's own, or for the daemon's
/// owner an agent this daemon runs.
pub(super) async fn subject(
    context: &DispatchContext,
    principal: Option<rtk_types::PrincipalId>,
) -> Result<(Arc<EndpointRuntime>, std::path::PathBuf)> {
    let own = context.endpoint()?;
    let Some(principal) = principal.filter(|principal| *principal != own.principal()) else {
        return Ok((own, context.state_dir.clone()));
    };
    require_controller(context).await?;
    context
        .agents
        .runtime_of(principal)
        .await
        .ok_or_else(|| Error::refused(Outcome::NotFound, "managed principal"))
}
