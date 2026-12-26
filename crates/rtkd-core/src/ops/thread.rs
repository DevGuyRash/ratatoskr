use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::ThreadCreate, Request::ThreadCreate(input)) => {
            if input
                .default_burn
                .as_ref()
                .is_some_and(|burn| burn.request.is_some())
            {
                return Err(Error::malformed("thread default cannot name a request"));
            }
            let thread = endpoint
                .endpoint()
                .create_thread_with_policy(
                    input.space,
                    input.title.clone(),
                    input.retention,
                    input.default_burn.map(|burn| rtk_proto::HeaderBurnClass {
                        triggers: rtk_types::BurnClass::new(burn.triggers),
                        hide_until_floor: burn.hide_until_floor,
                    }),
                )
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
            if view(endpoint.endpoint(), input.space, input.thread)
                .await?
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

/// Only a readable announcement supplies a title for a non-main thread (§6.12).
pub(super) async fn view(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
) -> Result<Option<rtk_api::dto::ThreadView>> {
    let info = endpoint.space_info(space).await.map_err(domain)?;
    let title = if thread == info.main_thread {
        Some("main".to_owned())
    } else {
        endpoint.thread_title(space, thread).await.map_err(domain)?
    };
    Ok(title.map(|title| rtk_api::dto::ThreadView {
        space,
        thread,
        title,
    }))
}

/// Offset cursors are presentation positions, never an authorization input. Reject malformed
/// cursors instead of silently replaying page zero; callers bound the collection through the SDK.
pub(crate) fn page<T>(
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
