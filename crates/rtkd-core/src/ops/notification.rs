use super::message::queued;
use super::*;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    match (operation, request) {
        (OperationId::SubscriptionRequest, Request::SubscriptionRequest(input)) => {
            queued(
                operation,
                endpoint
                    .offer_subscription(input.space, input.thread, input.principal)
                    .await,
                &context,
            )
            .await
        }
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
                &context,
            )
            .await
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
        (OperationId::ReputationRespond, Request::ReputationRespond(input)) => {
            queued(
                operation,
                endpoint
                    .respond_reputation_evidence(input.evidence, input.response)
                    .await,
                &context,
            )
            .await
        }
        _ => Err(Error::malformed("notification operation mismatch")),
    }
}
