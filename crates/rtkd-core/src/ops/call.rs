//! Call operations over the sequenced endpoint and separate media components (PRD §6.14, §25 B4).
use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("call operation mismatch"));
    }
    #[cfg(feature = "calls")]
    {
        let result = async {
            let endpoint = context.endpoint()?;
            let config = context.config.active_calls()?;
            endpoint
                .calls(config)
                .await?
                .dispatch(operation, request)
                .await
        }
        .await;
        match result {
            Ok(value) => Ok(value),
            Err(error) => crate::api::reported(operation, error.outcome(), None, error.context()),
        }
    }
    #[cfg(not(feature = "calls"))]
    {
        let _ = context;
        crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("calls component is not built"),
        )
    }
}
