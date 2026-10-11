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
    dispatch_endpoint(operation, request, endpoint.endpoint(), &context.changes).await
}

/// The endpoint-owned notification operations used by the local API driver.
pub async fn dispatch_endpoint(
    operation: OperationId,
    request: Request,
    endpoint: &rtk_sdk::Endpoint,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("notification operation mismatch"));
    }
    match (operation, request) {
        (OperationId::SubscriptionRequest, Request::SubscriptionRequest(input)) => queued(
            operation,
            endpoint
                .offer_subscription(input.space, input.thread, input.principal)
                .await,
            changes,
        ),
        (OperationId::ReputationInspect, Request::ReputationInspect(input)) => {
            let signals = endpoint
                .reputation_observations(input.space)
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
                    response: endpoint
                        .reputation_response_ref(view.signal.evidence)
                        .await
                        .map_err(domain)?,
                });
            }
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::NoticePost, Request::NoticePost(input)) => {
            let info = endpoint.space_info(input.space).await.map_err(domain)?;
            queued(
                operation,
                match input.notice.supersedes {
                    Some(supersedes) => {
                        endpoint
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
                changes,
            )
        }
        (OperationId::NoticeList, Request::NoticeList(input)) => {
            let spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.spaces().await.map_err(domain)?,
            };
            let mut items = Vec::new();
            for space in spaces {
                for notice in endpoint.notices(space).await.map_err(domain)? {
                    match super::message::read_endpoint(endpoint, notice.message).await {
                        Ok(message) => items.push(message),
                        Err(error) if super::message::hidden(&error.outcome()) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            items.sort_by_key(|item| (item.at, item.message.space, item.message.seq));
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::ReputationRespond, Request::ReputationRespond(input)) => queued(
            operation,
            endpoint
                .respond_reputation_evidence(input.evidence, input.response)
                .await,
            changes,
        ),
        _ => Err(Error::malformed("notification operation mismatch")),
    }
}

fn queued(
    operation: OperationId,
    result: rtk_sdk::Result<rtk_sdk::OutboxId>,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    match result {
        Ok(_) => {
            changes.send_modify(|value| *value = value.wrapping_add(1));
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
            crate::api::reported(operation, Outcome::CeremonyRequired, Some(proposal), None)
        }
        Err(error) => Err(domain(error)),
    }
}
