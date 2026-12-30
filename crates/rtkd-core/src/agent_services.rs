//! What the daemon does of itself for each local agent, as it does it for the installation's own
//! endpoint: it delivers the notices the agent registered, runs its side of its bridges and of what
//! platform users start with it, and sends and takes in its webhooks (PRD §17.3, §17.5, §17.6).
//!
//! An agent made or opened while the daemon runs is served from the next look on.
use std::{collections::BTreeMap, sync::Arc, time::Duration};

use rtk_bridges::transport::Gate;
use rtk_types::DeviceId;
use tokio_util::sync::CancellationToken;

use crate::{
    bridge_worker::BridgeWorker, notify_worker::NotifyWorker, ops::DispatchContext,
    webhooks::WebhookWorker,
};

/// How often the daemon looks whether there is an agent it does not serve yet.
const LOOK: Duration = Duration::from_secs(5);

pub struct AgentServices {
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl AgentServices {
    /// Serve every agent of `context`, each through `gate`.
    pub fn start<G: Gate + Clone + 'static>(context: Arc<DispatchContext>, gate: G) -> Self {
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(context, gate, stop.clone()));
        Self { stop, task }
    }
    /// Stop every agent's workers. What is on its way finishes.
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

struct Served {
    notify: NotifyWorker,
    bridges: BridgeWorker,
    webhooks: WebhookWorker,
}
impl Served {
    fn start<G: Gate + Clone + 'static>(context: &Arc<DispatchContext>, gate: &G) -> Self {
        Self {
            notify: NotifyWorker::start(context.clone(), gate.clone()),
            bridges: BridgeWorker::start(context.clone()),
            // One listener takes in the events of all of them: the installation's.
            webhooks: WebhookWorker::start_for_agent(context.clone(), gate.clone()),
        }
    }
    async fn shutdown(self) {
        tokio::join!(
            self.notify.shutdown(),
            self.bridges.shutdown(),
            self.webhooks.shutdown()
        );
    }
}

async fn run<G: Gate + Clone + 'static>(
    context: Arc<DispatchContext>,
    gate: G,
    stop: CancellationToken,
) {
    let mut ticker = tokio::time::interval(LOOK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut served: BTreeMap<DeviceId, Served> = BTreeMap::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            _ = ticker.tick() => {}
        }
        for agent in context.of_agents().await {
            if let Some(runtime) = &agent.endpoint {
                served
                    .entry(runtime.device())
                    .or_insert_with(|| Served::start(&agent, &gate));
            }
        }
    }
    futures::future::join_all(served.into_values().map(Served::shutdown)).await;
}
