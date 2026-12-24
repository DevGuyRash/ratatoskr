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
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            if let Some(crate::custody::CustodianPeer::Service(_)) = context.custodian {
                use crate::config::DaemonConfig;
                let next = DaemonConfig::from_toml(&document.toml)?;
                next.require_installed()?;
                next.require_reach_of(&DaemonConfig::from_toml(&context.config.get()?.toml)?)?;
            }
            crate::api::completed(operation, context.config.replace(document.toml).await?)
        }
        _ => unavailable(operation, "configuration operation mismatch"),
    }
}
