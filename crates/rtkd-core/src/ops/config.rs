use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match (operation, request) {
        (OperationId::ConfigGet, Request::ConfigGet(_)) => {
            crate::api::completed(operation, context.config.get()?)
        }
        (OperationId::ConfigSet, Request::ConfigSet(document)) => {
            #[cfg(target_os = "linux")]
            if let Some(crate::custody::CustodianPeer::Service(_)) = context.custodian {
                crate::config::DaemonConfig::from_toml(&document.toml)?.require_installed()?;
            }
            crate::api::completed(operation, context.config.replace(document.toml).await?)
        }
        _ => unavailable(operation, "configuration operation mismatch"),
    }
}
