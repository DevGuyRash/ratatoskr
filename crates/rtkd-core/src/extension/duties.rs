//! What a daemon does for its extensions between invocations (PRD §10.2, §16.4): it looks up the
//! E2 effects whose outcome an invocation left open, also after a crash of the daemon.
use crate::endpoint::EndpointRuntime;
use rtk_types::HasOutcome;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// How often the daemon looks for effects that are due. Each effect has its own growing pauses.
const TICK: Duration = Duration::from_secs(5);

/// The one owner of these lookups for `runtime`. A daemon without provisioned modules has none.
pub(crate) async fn run(runtime: Arc<EndpointRuntime>) {
    let Ok(extensions) = runtime.extensions().cloned() else {
        return;
    };
    let mut waits = BTreeMap::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let Ok(client) = runtime.sequencer().await else {
            continue;
        };
        if let Err(error) = extensions
            .look_up_effects(runtime.endpoint(), &client, &mut waits)
            .await
        {
            tracing::debug!(outcome = %error.outcome(), "extension effect lookups deferred");
        }
    }
}
