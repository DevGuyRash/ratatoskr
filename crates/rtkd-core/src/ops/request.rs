use super::*;
use rtk_proto::{Audience, ResultStatus};
use rtk_sdk::{EffectRunner, RequestSnapshot, RequestSpec};
use rtk_types::Generation;
use std::collections::BTreeSet;
use std::time::Duration;

const BROKER_WAIT: Duration = Duration::from_secs(30);

/// Dispatch the request lifecycle through the endpoint's typed request machine. The daemon owns
/// only DTO translation and waits for the broker acknowledgment; claim fencing, ancestry and
/// result validation stay in `rtk-sdk`/`rtk-broker`.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("request operation mismatch"));
    }
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::RequestSubmit, Request::RequestSubmit(input)) => {
            let capability = input
                .capability_ref
                .ok_or_else(|| Error::refused(Outcome::PolicyDenied, "request capability"))?
                .decode()
                .map_err(|_| Error::malformed("request capability"))?;
            let args = rtk_codec::to_vec(&input.args)
                .map_err(|_| Error::malformed("request arguments"))?;
            let audience = if input.targets.is_empty() {
                Audience::ThreadSubscribers
            } else {
                Audience::Principals(input.targets.into_iter().collect::<BTreeSet<_>>())
            };
            let (outbox, request_id) = endpoint
                .endpoint()
                .request_with_id(
                    RequestSpec {
                        space: input.space,
                        thread: input.thread,
                        op: input.operation,
                        args,
                        capability,
                        deadline: input.deadline,
                        parent: input.parent_request,
                        audience,
                        wake: input.wake,
                        wake_targets: BTreeSet::new(),
                    },
                    input.request,
                )
                .await
                .map_err(domain)?;
            let client = endpoint.sequencer().await?;
            client
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, request_id)
                .await
                .map_err(domain)?
                .ok_or_else(|| {
                    Error::refused(
                        Outcome::OutcomeUnknown { reason: None },
                        "request projection",
                    )
                })?;
            crate::api::completed(operation, view(snapshot))
        }
        (OperationId::RequestGet, Request::RequestGet(input)) => {
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            crate::api::completed(operation, view(snapshot))
        }
        (OperationId::Claim | OperationId::ClaimRenew, Request::Claim(input)) => {
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            let generation = input
                .generation
                .or_else(|| snapshot.claim.and_then(|claim| claim.1.next()))
                .unwrap_or(Generation(1));
            let client = endpoint.sequencer().await?;
            if operation == OperationId::Claim {
                EffectRunner::new(endpoint.endpoint().clone())
                    .claim(&client, input.space, input.request, generation)
                    .await
                    .map_err(domain)?;
            } else {
                let outbox = endpoint
                    .endpoint()
                    .progress(
                        input.space,
                        snapshot.thread,
                        input.request,
                        "renewed".into(),
                        generation,
                    )
                    .await
                    .map_err(domain)?;
                client
                    .wait_accepted(outbox, BROKER_WAIT)
                    .await
                    .map_err(domain)?;
            }
            let at = endpoint.endpoint().now();
            crate::api::completed(
                operation,
                rtk_api::dto::ClaimResult {
                    request: input.request,
                    executor: endpoint.principal(),
                    generation,
                    expires: at.saturating_add(input.lease),
                },
            )
        }
        (OperationId::Result, Request::Result(input)) => {
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.result.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            let output = rtk_codec::to_vec(&input.result.output)
                .map_err(|_| Error::malformed("request result"))?;
            let outbox = endpoint
                .endpoint()
                .send_result(
                    input.space,
                    snapshot.thread,
                    input.result.request,
                    input.result.status,
                    output,
                )
                .await
                .map_err(domain)?;
            let client = endpoint.sequencer().await?;
            client
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let current = endpoint
                .endpoint()
                .request_snapshot(input.space, input.result.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| {
                    Error::refused(
                        Outcome::OutcomeUnknown { reason: None },
                        "request projection",
                    )
                })?;
            crate::api::completed(operation, view(current))
        }
        _ => unavailable(operation, "request operation is not assembled"),
    }
}

fn view(snapshot: RequestSnapshot) -> rtk_api::dto::RequestView {
    let (state, outcome, result, accepted) = match snapshot.result {
        None => (rtk_api::dto::RequestStateView::Submitted, None, None, false),
        Some((ResultStatus::Completed, message)) => (
            rtk_api::dto::RequestStateView::OperationallyClosed,
            None,
            Some(message),
            true,
        ),
        Some((ResultStatus::Failed(outcome), message)) => (
            rtk_api::dto::RequestStateView::OperationallyClosed,
            Some(outcome),
            Some(message),
            true,
        ),
    };
    rtk_api::dto::RequestView {
        space: snapshot.space,
        request: snapshot.request,
        state,
        deadline: snapshot.deadline,
        result,
        outcome,
        accepted,
    }
}
