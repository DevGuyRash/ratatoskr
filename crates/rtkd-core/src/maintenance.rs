//! The daemon's owner of endpoint upkeep that no caller drives (PRD §13.9 admission keys).
//!
//! One task per daemon runs a pass over the daemon's endpoint and every managed agent endpoint
//! whenever the daemon's endpoint changes, and at least every [`INTERVAL`]. The SDK decides each
//! step inside its own transactions; this module only supplies the broker session and the
//! schedule. A fault in one endpoint or space is logged and retried at the next pass.
#![cfg(unix)]

use crate::{endpoint::EndpointRuntime, ops::DispatchContext};
use rtk_types::HasOutcome;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// The longest time between two passes.
pub const INTERVAL: Duration = Duration::from_secs(5);
/// The shortest time between two passes, however often the endpoint changes.
const SETTLE: Duration = Duration::from_millis(250);

/// Run passes until `stop` is cancelled.
pub async fn run(context: Arc<DispatchContext>, stop: CancellationToken) {
    let mut changes = context
        .endpoint
        .as_ref()
        .map(|runtime| runtime.endpoint().changes());
    loop {
        let mut runtimes: Vec<Arc<EndpointRuntime>> = context.endpoint.iter().cloned().collect();
        runtimes.extend(context.agents.endpoints().await);
        for runtime in runtimes {
            pass(&runtime).await;
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(SETTLE) => {}
        }
        let changed = async {
            match changes.as_mut() {
                Some(changes) => {
                    if changes.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = stop.cancelled() => return,
            () = changed => {}
            () = tokio::time::sleep(INTERVAL) => {}
        }
    }
}

/// One pass over one endpoint.
pub async fn pass(runtime: &EndpointRuntime) {
    // Admission keys and cards need the sequencer; without one there is nothing to publish yet.
    if let Ok(client) = runtime.sequencer().await
        && let Err(error) = runtime.endpoint().maintain_admission_keys(&client).await
    {
        tracing::warn!(outcome = %error.outcome(), "admission key upkeep deferred");
    }
}
