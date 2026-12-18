//! The daemon's owner of endpoint upkeep that no caller drives (PRD §13.9 admission keys, §6.10
//! endpoint-local reminders, §4.6 safe rejoin and readmission).
//!
//! One task per daemon runs a pass over the daemon's endpoint and every managed agent endpoint
//! whenever the daemon's endpoint changes, when a reminder comes due, and at least every
//! [`INTERVAL`]. Each pass fires every endpoint's due reminders first, so no broker exchange
//! delays a local timer, and then takes each endpoint's broker steps. The SDK decides each step
//! inside its own transactions; this module only supplies the broker session and the schedule. A
//! fault in one endpoint, space or reminder is logged and retried at a later pass, and a stop
//! ends the task at once, mid-pass too: every step it interrupts is either committed or not.
#![cfg(unix)]

use crate::{endpoint::EndpointRuntime, ops::DispatchContext};
use rtk_types::{HasOutcome, Timestamp};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// The longest time between two passes.
pub const INTERVAL: Duration = Duration::from_secs(5);
/// The shortest time between two passes, however often the endpoint changes.
const SETTLE: Duration = Duration::from_secs(1);

/// Run passes until `stop` is cancelled. The first pass runs at once, so a reminder that came
/// due while the daemon was down fires at its start.
pub async fn run(context: Arc<DispatchContext>, stop: CancellationToken) {
    let mut changes = context
        .endpoint
        .as_ref()
        .map(|runtime| runtime.endpoint().changes());
    loop {
        let mut runtimes: Vec<Arc<EndpointRuntime>> = context.endpoint.iter().cloned().collect();
        runtimes.extend(context.agents.endpoints().await);
        let passes = async {
            let mut next = None::<Timestamp>;
            let mut fired = false;
            for runtime in &runtimes {
                let upkeep = reminders(runtime).await;
                fired |= upkeep.fired;
                next = match (next, upkeep.next_reminder) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
            }
            for runtime in &runtimes {
                exchange(runtime).await;
            }
            (fired, next)
        };
        let (fired, next) = tokio::select! {
            () = stop.cancelled() => return,
            upkeep = passes => upkeep,
        };
        if fired {
            // Wake API watchers: a fired reminder is listed with when it fired.
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(SETTLE) => {}
        }
        let wait = next.map_or(INTERVAL, |at| {
            let now = rtk_env::Clock::now(&rtk_env::SystemClock);
            Duration::from_millis(at.saturating_since(now).as_millis()).min(INTERVAL)
        });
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
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// What firing one endpoint's reminders found.
struct Upkeep {
    /// Whether a reminder fired.
    fired: bool,
    /// When the endpoint's next unfired reminder is due.
    next_reminder: Option<Timestamp>,
}

/// Fire one endpoint's due reminders (§6.10).
async fn reminders(runtime: &EndpointRuntime) -> Upkeep {
    let endpoint = runtime.endpoint();
    let fired = match endpoint.due_reminders().await {
        Ok(fired) => {
            for reminder in &fired {
                tracing::info!(late = reminder.late, "reminder fired");
            }
            !fired.is_empty()
        }
        Err(error) => {
            tracing::warn!(outcome = %error.outcome(), "reminders deferred");
            false
        }
    };
    Upkeep {
        fired,
        next_reminder: endpoint.next_reminder().await.ok().flatten(),
    }
}

/// Take one endpoint's broker steps. Without a sequencer there is nothing to exchange yet.
async fn exchange(runtime: &EndpointRuntime) {
    let endpoint = runtime.endpoint();
    if let Ok(client) = runtime.sequencer().await {
        // Safe rejoin (§4.6): a restored endpoint asks to be readmitted with fresh leaves and
        // then resynchronizes; an `invite` holder readmits the restored devices that asked it.
        if let Err(error) = endpoint.drive_rejoin(&client).await {
            tracing::warn!(outcome = %error.outcome(), "safe rejoin continues at the next pass"); eprintln!("DEBUG rejoin {error:?}");
        }
        if let Err(error) = endpoint.drive_readmissions(&client).await {
            tracing::warn!(outcome = %error.outcome(), "readmission continues at the next pass");
        }
        if let Err(error) = endpoint.maintain_admission_keys(&client).await {
            tracing::warn!(outcome = %error.outcome(), "admission key upkeep deferred");
        }
    }
}
