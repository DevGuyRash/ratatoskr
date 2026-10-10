use super::*;

/// The router assigns these operations to `message`; that module delegates them here.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("notification operation mismatch"));
    }
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::SubscriptionRequest, Request::SubscriptionRequest(input)) => {
            super::message::queued(
                operation,
                endpoint
                    .endpoint()
                    .offer_subscription(input.space, input.thread, input.principal)
                    .await,
                &context,
            )
        }
        (OperationId::ReputationInspect, Request::ReputationInspect(input)) => {
            let signals = endpoint
                .endpoint()
                .reputation(endpoint.principal())
                .await
                .map_err(domain)?;
            let mut items = Vec::new();
            for view in signals.into_iter().filter(|view| {
                input
                    .space
                    .is_none_or(|space| view.signal.evidence.space == space)
            }) {
                let observation = match view.signal.kind {
                    rtk_sdk::SignalKind::ObservedMessage => "observed-message",
                    rtk_sdk::SignalKind::DefectReport => "defect-report",
                    rtk_sdk::SignalKind::DeniedDelivery => "denied-delivery",
                    rtk_sdk::SignalKind::Report => "report",
                };
                items.push(rtk_api::dto::ReputationInput {
                    evidence: view.signal.evidence,
                    observation: observation.into(),
                    evidence_available: !view.evidence_unavailable,
                    // The SDK keeps the subject's signed response as local authenticated
                    // metadata. The surface DTO predates that representation and can carry only
                    // a message reference; omit it rather than inventing one.
                    response: None,
                });
            }
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::NoticePost, Request::NoticePost(input)) => {
            let info = endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?;
            super::message::queued(
                operation,
                match input.notice.supersedes {
                    Some(supersedes) => {
                        endpoint
                            .endpoint()
                            .post_notice_superseding(
                                input.space,
                                info.main_thread,
                                input.notice.text,
                                input.notice.scope,
                                input.notice.expiry,
                                supersedes,
                            )
                            .await
                    }
                    None => {
                        endpoint
                            .endpoint()
                            .post_notice(
                                input.space,
                                info.main_thread,
                                input.notice.text,
                                input.notice.scope,
                                input.notice.expiry,
                            )
                            .await
                    }
                },
                &context,
            )
        }
        (OperationId::NoticeList, Request::NoticeList(input)) => {
            let spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.endpoint().spaces().await.map_err(domain)?,
            };
            let mut items = Vec::new();
            for space in spaces {
                for notice in endpoint.endpoint().notices(space).await.map_err(domain)? {
                    match super::message::read(&endpoint, notice.message).await {
                        Ok(message) => items.push(message),
                        Err(error) if super::message::hidden(&error.outcome()) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            items.sort_by_key(|item| (item.at, item.message.space, item.message.seq));
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::ReputationRespond, Request::ReputationRespond(_)) => unavailable(
            operation,
            "sequenced reputation response transport is not assembled",
        ),
        _ => Err(Error::malformed("notification operation mismatch")),
    }
}
