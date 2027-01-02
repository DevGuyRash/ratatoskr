//! Endpoint-local reminders (PRD §6.10): set and listed here, fired by the daemon's upkeep task
//! on the device that set them, never on another.
use super::*;
use rtk_env::log::{Step, note};

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::ReminderSet, Request::ReminderSet(input)) => {
            let id = endpoint
                .endpoint()
                .set_reminder(input.at, input.note.clone())
                .await
                .map_err(domain)?;
            context.lifecycle.reminders.notify_one();
            crate::api::completed(
                operation,
                rtk_api::dto::ReminderView {
                    reminder: rtk_api::dto::ReminderId(id.0),
                    at: input.at,
                    note: input.note,
                    fired_at: None,
                    late: false,
                },
            )
        }
        (OperationId::ReminderList, Request::ReminderList(input)) => {
            if input.space.is_some() {
                return Err(Error::malformed("reminders belong to no space"));
            }
            let items = endpoint
                .endpoint()
                .reminders()
                .await
                .map_err(domain)?
                .into_iter()
                .map(|reminder| rtk_api::dto::ReminderView {
                    reminder: rtk_api::dto::ReminderId(reminder.id.0),
                    at: reminder.at,
                    note: reminder.note,
                    fired_at: reminder.fired_at,
                    late: reminder.late,
                })
                .collect();
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        _ => Err(Error::malformed("reminder operation mismatch")),
    }
}

impl DispatchContext {
    /// Check missed timers at startup. A new reminder wakes this task even if the previous
    /// earliest deadline was far away. No broker session or failover is involved.
    pub async fn run_reminders(self: Arc<Self>) {
        use std::time::Duration;
        let stop = &self.lifecycle.shutdown;
        while !stop.is_cancelled() {
            let agents = self.agents.endpoints().await;
            let mut wait = Duration::from_secs(60);
            for runtime in self.endpoint.iter().chain(&agents) {
                let endpoint = runtime.endpoint();
                match endpoint.poll_reminders().await {
                    Ok((due, next)) => {
                        if !due.is_empty() {
                            self.changes
                                .send_modify(|value| *value = value.wrapping_add(1));
                        }
                        if let Some(next) = next {
                            wait = wait.min(Duration::from_millis(
                                next.saturating_since(endpoint.now()).as_millis(),
                            ));
                        }
                    }
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Reminders,
                            "device reminders deferred",
                            retry = Duration::from_secs(5),
                            outcome = error.outcome()
                        );
                        wait = wait.min(Duration::from_secs(5));
                    }
                }
            }
            tokio::select! {
                () = stop.cancelled() => break,
                () = self.lifecycle.reminders.notified() => {},
                () = tokio::time::sleep(wait) => {},
            }
        }
    }
}
