//! A principal's own directory listing (PRD §13.1, §13.9). Only its controller lists, edits or
//! unlists it: the daemon's owner, for itself and for the agents it runs. An agent reads its
//! listing and never changes it.
use super::*;
use rtk_api::dto::{ListingEditRequest, ListingRequest, ListingView};

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let listing = match (operation, request) {
        (OperationId::DirectoryCard, Request::DirectoryCard(ListingRequest { principal })) => {
            let (runtime, _) = subject(&context, principal).await?;
            runtime.sequencer().await?.listing().await
        }
        (OperationId::DirectoryUnlist, Request::DirectoryUnlist(ListingRequest { principal })) => {
            require_controller(&context).await?;
            let (runtime, _) = subject(&context, principal).await?;
            runtime.sequencer().await?.unlist_principal().await
        }
        (OperationId::DirectoryList, Request::DirectoryList(input)) => {
            let (client, mut edit, runtime) = change(&context, input).await?;
            if edit.name.is_none() && client.listing().await.map_err(domain)?.card.is_none() {
                edit.name = runtime.display_name()?;
            }
            client.list_principal(edit).await
        }
        (OperationId::DirectoryEdit, Request::DirectoryEdit(input)) => {
            let (client, edit, _) = change(&context, input).await?;
            client.edit_listing(edit).await
        }
        _ => return Err(Error::malformed("directory operation mismatch")),
    }
    .map_err(domain)?;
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

async fn change(
    context: &DispatchContext,
    input: ListingEditRequest,
) -> Result<(
    Arc<rtk_sdk::BrokerClient>,
    rtk_sdk::CardEdit,
    Arc<EndpointRuntime>,
)> {
    require_controller(context).await?;
    let (runtime, state_dir) = subject(context, input.principal).await?;
    let client = runtime.sequencer().await?;
    let card = input.card;
    let handle = match card.handle {
        Some(raw) if !raw.is_empty() => {
            let handle = rtk_identity::normalize_handle(&raw)
                .map_err(domain)?
                .as_str();
            if super::handle::resolve(&runtime, &state_dir, &handle).await? != runtime.principal() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the handle names another principal",
                ));
            }
            Some(handle)
        }
        other => other,
    };
    Ok((
        client,
        rtk_sdk::CardEdit {
            name: card.name,
            description: card.description,
            capabilities: card.capabilities,
            accepted_operations: card.accepted_operations,
            accepts_introductions: card.accepts_introductions,
            wake_tier: card.wake_tier,
            gateway: card.gateway,
            handle,
        },
        runtime,
    ))
}

/// Refuse a caller that is an agent of this daemon: the card says what its controller declares.
async fn require_controller(context: &DispatchContext) -> Result<()> {
    match context.caller {
        Some(caller)
            if context.agents.is_managed().await
                && !context.agents.is_owner(caller.token).await =>
        {
            Err(Error::refused(
                Outcome::PolicyDenied,
                "a controller lists its principal",
            ))
        }
        _ => Ok(()),
    }
}

/// The endpoint of `principal` and its state directory: the caller's own, or for the daemon's
/// owner an agent this daemon runs.
async fn subject(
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
        .ok_or_else(|| Error::refused(Outcome::NotFound, "listing principal"))
}
