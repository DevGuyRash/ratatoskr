//! Call operations over the sequenced endpoint and separate media components (PRD §6.14, §25 B4).
use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    #[cfg(all(unix, feature = "calls"))]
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
    #[cfg(not(all(unix, feature = "calls")))]
    {
        let _ = (request, context);
        crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("this build has no calls component"),
        )
    }
}

impl DispatchContext {
    /// Start the call driver with the daemon: a call this device started or took part in before
    /// the daemon last went away is settled now, not when somebody next uses calls.
    pub async fn resume_calls(&self) {
        #[cfg(all(unix, feature = "calls"))]
        if let Some(endpoint) = &self.endpoint
            && let Err(error) = async { endpoint.calls(self.config.active_calls()?).await }.await
        {
            tracing::warn!(outcome = %error.outcome(), "call driver not started");
        }
    }
}
