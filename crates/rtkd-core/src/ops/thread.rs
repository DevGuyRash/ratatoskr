use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::ThreadCreate, Request::ThreadCreate(input)) => {
            let thread = endpoint
                .endpoint()
                .create_thread(input.space, input.title.clone())
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::ThreadView {
                    space: input.space,
                    thread,
                    title: input.title,
                },
            )
        }
        _ => unavailable(operation, "thread projection assembly"),
    }
}
