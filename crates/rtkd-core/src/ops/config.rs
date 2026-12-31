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
            use crate::config::DaemonConfig;
            let next = DaemonConfig::from_toml(&document.toml)?;
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            let installed = matches!(
                context.custodian,
                Some(crate::custody::CustodianPeer::Service(_))
            );
            #[cfg(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            )))]
            let installed = false;
            if installed {
                next.require_installed()?;
                next.require_reach_of(&DaemonConfig::from_toml(&context.config.get()?.toml)?)?;
            } else {
                next.require_commands()?;
            }
            crate::api::completed(operation, context.config.replace(document.toml).await?)
        }
        _ => unavailable(operation, "configuration operation mismatch"),
    }
}
