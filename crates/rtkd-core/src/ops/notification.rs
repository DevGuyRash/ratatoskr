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
            for view in signals {
                use rtk_api::dto::ReputationObservation as Observation;
                items.push(rtk_api::dto::ReputationInput {
                    subject: view.signal.subject,
                    observer: view.signal.observer,
                    evidence: view.signal.evidence,
                    observation: match view.signal.kind {
                        rtk_sdk::SignalKind::Bounce => Observation::Bounce,
                        rtk_sdk::SignalKind::DefectReport => Observation::DefectReport,
                        rtk_sdk::SignalKind::Quarantine => Observation::Quarantine,
                        rtk_sdk::SignalKind::VerifiedReport => Observation::VerifiedReport,
                    },
                    observed_at: view.signal.observed_at,
                    weight_permille: 1000u16
                        .checked_shr(u32::try_from(view.half_lives).unwrap_or(u32::MAX))
                        .unwrap_or(0),
                    evidence_available: !view.evidence_unavailable,
                    response: endpoint
                        .reputation_response_ref(view.signal.evidence)
                        .await
                        .map_err(domain)?,
                });
            }
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::DefectReport, Request::DefectReport(input)) => {
            let intent = super::message::intent_digest(operation, &input)?;
            let report = defect_report(
                input.target,
                input.steps,
                input.observed,
                input.expected,
                input.severity,
                input.fingerprint,
            )?;
            queued(
                operation,
                endpoint
                    .report_defect(
                        input.space,
                        input.thread,
                        report,
                        false,
                        input.idempotency_key,
                        intent,
                    )
                    .await,
                &context,
            )
            .await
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

/// The report a caller described, refused when it says too little to act on or is too long to
/// read (§11.8: target, steps, observed against expected, severity).
fn defect_report(
    target: String,
    steps: Vec<String>,
    observed: String,
    expected: String,
    severity: rtk_proto::Severity,
    fingerprint: Option<String>,
) -> Result<rtk_proto::DefectReport> {
    let named = |text: &str| !text.trim().is_empty() && text.len() <= 16 * 1024;
    if !named(&target)
        || !named(&observed)
        || !named(&expected)
        || steps.len() > 64
        || !steps.iter().all(|step| named(step))
        || fingerprint
            .as_ref()
            .is_some_and(|value| !named(value) || value.len() > 128)
    {
        return Err(Error::malformed("defect report"));
    }
    let fingerprint = match fingerprint {
        Some(fingerprint) => fingerprint,
        None => {
            let digest = rtk_proto::tagged_digest("ratatoskr.defect", &(&target, &observed))
                .map_err(domain)?;
            data_encoding::HEXLOWER.encode(&digest[..8])
        }
    };
    Ok(rtk_proto::DefectReport {
        target,
        steps,
        observed,
        expected,
        severity,
        fingerprint,
    })
}
