use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let (OperationId::Up, Request::Up(input)) = (operation, request) else {
        return Err(Error::malformed("up operation mismatch"));
    };
    let endpoint = context.endpoint()?;
    if let Some(display_name) = input.display_name {
        endpoint.set_display_name(display_name)?;
    }
    let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
    // Another agent uses the broker its installation has: it starts that one if need be, and
    // never chooses a different one for everybody.
    let owner = context.agents.installation_of(&endpoint).await;
    if owner.is_some() && input.broker.is_some() {
        return Err(Error::denied("the installation chooses its broker"));
    }
    let host = owner.as_ref().unwrap_or(&endpoint);
    let broker = input.broker.as_deref().or(config.broker_endpoint());
    let embedded_broker = if let Some(broker) = broker {
        if let Err(error) = host.start_remote_broker(broker).await {
            return crate::api::reported(
                operation,
                error.outcome(),
                None,
                error.context().or(Some("remote broker attachment")),
            );
        }
        false
    } else {
        if let Err(error) = host.start_embedded_broker().await {
            return crate::api::reported(
                operation,
                error.outcome(),
                None,
                error.context().or(Some("embedded broker attachment")),
            );
        }
        true
    };
    match &owner {
        Some(owner) => endpoint.attach_with(owner).await?,
        None => context.agents.attach().await,
    }
    let (_space, info) = endpoint.ensure_solo().await?;
    let proposal = match endpoint.endpoint().prepare_recovery_handoff().await {
        Ok(proposal) => proposal,
        Err(error) => {
            let error = super::super::endpoint::assembly(error, "recovery proposal");
            return crate::api::reported(operation, error.outcome(), None, error.context());
        }
    };
    crate::api::completed(
        operation,
        rtk_api::dto::UpResult {
            principal: endpoint.principal(),
            device: endpoint.device(),
            solo: super::space_view(&info),
            embedded_broker,
            recovery_proposal: proposal,
            consent: crate::consent::standing(&endpoint).await?,
            classes: context.classes.clone(),
        },
    )
}
