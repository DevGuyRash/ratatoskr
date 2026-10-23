//! Endpoint-local reminders (PRD §6.10): set and listed here, fired by the daemon's upkeep task
//! on the device that set them, never on another.
use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("reminder operation mismatch"));
    }
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::ReminderSet, Request::ReminderSet(input)) => {
            let id = endpoint
                .endpoint()
                .set_reminder(input.at, input.note.clone())
                .await
                .map_err(domain)?;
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
