use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::MessageSend, Request::MessageSend(input)) => {
            let info = endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?;
            let thread = input.thread.unwrap_or(info.main_thread);
            endpoint
                .endpoint()
                .send_text(input.space, thread, input.text)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::Inbox, Request::Inbox(_)) => crate::api::completed(
            operation,
            rtk_api::dto::InboxPage {
                messages: Vec::new(),
                next_cursor: None,
            },
        ),
        _ => unavailable(operation, "message broker and projection assembly"),
    }
}
