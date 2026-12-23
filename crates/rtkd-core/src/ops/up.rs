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
    let broker = match input.broker {
        Some(broker) => Some(broker),
        None => endpoint.remote_broker(&config)?,
    };
    let embedded_broker = if let Some(broker) = broker {
        if let Err(error) = endpoint.start_remote_broker(&broker).await {
            return crate::api::reported(
                operation,
                error.outcome(),
                None,
                error.context().or(Some("remote broker attachment")),
            );
        }
        false
    } else {
        if let Err(error) = endpoint.start_embedded_broker().await {
            return crate::api::reported(
                operation,
                error.outcome(),
                None,
                error.context().or(Some("embedded broker attachment")),
            );
        }
        true
    };
    // Publish what the installed custodian earns now rather than at the next maintenance round:
    // S2 waits for it (§25 F2).
    #[cfg(target_os = "linux")]
    if matches!(
        &context.custodian,
        Some(crate::custody::CustodianPeer::Service(_))
    ) && let Err(error) = crate::identity::maintain(&endpoint).await
    {
        tracing::warn!(target: "rtk_service", %error, "custodian publication waits for the next maintenance round");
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
            classes: context.current_classes().await,
        },
    )
}
