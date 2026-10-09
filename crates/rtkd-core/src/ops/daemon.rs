use super::*;

pub async fn dispatch(
    operation: OperationId,
    _request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match operation {
        OperationId::DaemonStatus => {
            let mut running = context.running.clone();
            for (role, peer) in &context.peers {
                if peer.check().is_err() {
                    let daemon_role = match role {
                        ProcessRole::Custodian => Some(rtk_api::dto::DaemonRole::Custodian),
                        ProcessRole::Broker => Some(rtk_api::dto::DaemonRole::Broker),
                        _ => None,
                    };
                    if let Some(role) = daemon_role {
                        running.retain(|candidate| candidate != &role);
                    }
                }
            }
            crate::api::completed(
                operation,
                rtk_api::dto::DaemonStatus {
                    running,
                    classes: context.classes.clone(),
                },
            )
        }
        OperationId::Pair => crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no-vetting-record:cpace"),
        ),
        _ => unavailable(operation, "daemon role transition assembly"),
    }
}
