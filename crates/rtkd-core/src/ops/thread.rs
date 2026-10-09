use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("thread operation mismatch"));
    }
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::ThreadCreate, Request::ThreadCreate(input)) => {
            if input.retention.is_some() {
                return unavailable(operation, "SDK thread retention override is not assembled");
            }
            let thread = endpoint
                .endpoint()
                .create_thread(input.space, input.title.clone())
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::completed(
                operation,
                rtk_api::dto::ThreadView {
                    space: input.space,
                    thread,
                    title: input.title,
                },
            )
        }
        (OperationId::ThreadList, Request::ThreadList(input)) => {
            let space = input
                .space
                .ok_or_else(|| Error::malformed("thread list requires space"))?;
            let threads = endpoint.endpoint().threads(space).await.map_err(domain)?;
            let items = threads
                .into_iter()
                .map(|(thread, title)| rtk_api::dto::ThreadView {
                    space,
                    thread,
                    title,
                })
                .collect();
            crate::api::completed(operation, page(items, &input)?)
        }
        (OperationId::ThreadFollow, Request::ThreadFollow(input))
        | (OperationId::ThreadUnfollow, Request::ThreadUnfollow(input)) => {
            // Resolve only the addressed thread. Subscription policy belongs to the SDK;
            // following does not require enumerating the entire readable title catalogue.
            let info = endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?;
            if input.thread != info.main_thread
                && endpoint
                    .endpoint()
                    .thread_title(input.space, input.thread)
                    .await
                    .map_err(domain)?
                    .is_none()
            {
                return Err(Error::refused(Outcome::NotFound, "thread"));
            }
            endpoint
                .endpoint()
                .set_subscription(
                    input.space,
                    input.thread,
                    operation == OperationId::ThreadFollow,
                )
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            // The local subscription is durable. Its sealed announcement remains in the outbox.
            crate::api::completed(operation, rtk_api::dto::Empty {})
        }
        _ => Err(Error::malformed("thread operation mismatch")),
    }
}

/// Offset cursors are presentation positions, never an authorization input. Reject malformed
/// cursors instead of silently replaying page zero; callers bound the collection through the SDK.
pub(super) fn page<T>(
    items: Vec<T>,
    request: &rtk_api::dto::PageRequest,
) -> Result<rtk_api::dto::Page<T>> {
    let offset = offset(request)?;
    let count = items.len();
    let end = offset.saturating_add(request.limit as usize).min(count);
    Ok(rtk_api::dto::Page {
        items: items
            .into_iter()
            .skip(offset)
            .take(request.limit as usize)
            .collect(),
        next_cursor: (end < count).then(|| end.to_string()),
    })
}

pub(super) fn offset(request: &rtk_api::dto::PageRequest) -> Result<usize> {
    if !(1..=rtk_api::dto::MAX_PAGE_ITEMS).contains(&request.limit) {
        return Err(Error::malformed("page limit"));
    }
    match request.cursor.as_deref() {
        None => Ok(0),
        Some(cursor) if !cursor.is_empty() && cursor.bytes().all(|byte| byte.is_ascii_digit()) => {
            cursor.parse().map_err(|_| Error::malformed("page cursor"))
        }
        Some(_) => Err(Error::malformed("page cursor")),
    }
}
