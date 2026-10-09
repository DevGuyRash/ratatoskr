use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let (OperationId::Up, Request::Up(input)) = (operation, request) else {
        return Err(Error::malformed("up operation mismatch"));
    };
    if input.display_name.is_some() {
        return unavailable(
            operation,
            "principal display-name publication is not connected",
        );
    }
    let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
    if input
        .broker
        .as_deref()
        .or(config.broker_endpoint())
        .is_some()
    {
        return unavailable(
            operation,
            "remote broker enrollment and pinned trust are required",
        );
    }
    let endpoint = context.endpoint()?;
    let (_space, info) = endpoint.ensure_solo().await?;
    endpoint.start_embedded_broker().await?;
    let proposal = endpoint
        .endpoint()
        .prepare_recovery_handoff()
        .await
        .map_err(domain)?;
    crate::api::completed(
        operation,
        rtk_api::dto::UpResult {
            principal: endpoint.principal(),
            device: endpoint.device(),
            solo: super::space_view(&info),
            embedded_broker: true,
            recovery_proposal: proposal,
            classes: context.classes.clone(),
        },
    )
}
