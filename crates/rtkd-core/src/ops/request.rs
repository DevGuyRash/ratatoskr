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
            // The preferred request ID is selected on the first submission; it is not a
            // different logical intent when a retry supplies a fresh ID (§10.1, §10.3).
            let fields = (
                input.space,
                input.thread,
                &input.operation,
                &input.args,
                &input.capability_ref,
                input.parent_request,
                input.deadline,
                input.wake,
                &input.targets,
            );
            let intent = if input.independently_reproducible_evidence {
                super::message::intent_digest(
                    operation,
                    &(fields, "independently-reproducible-evidence"),
                )?
            } else {
                // Existing clients and persisted retry keys retain their original intent.
                super::message::intent_digest(operation, &fields)?
            };
            let previous = endpoint
                .endpoint()
                .request_submission(input.space, input.idempotency_key, intent)
                .await
                .map_err(domain)?;
            let (outbox, request_id) = if let Some(previous) = previous {
                previous
            } else {
                endpoint
                    .endpoint()
                    .check_acceptance_contract(
                        input.space,
                        input.thread,
                        input.deadline,
                        input.independently_reproducible_evidence,
                    )
                    .await
                    .map_err(domain)?;
                let capability = match input.capability_ref {
                    Some(capability) => capability
                        .decode()
                        .map_err(|_| Error::malformed("request capability"))?,
                    None => {
                        let now = endpoint.endpoint().now();
                        if input.deadline <= now {
                            return Err(Error::refused(Outcome::TimedOut, "request deadline"));
                        }
                        endpoint
                            .endpoint()
                            .request_capability(
                                input.space,
                                input.operation.clone(),
                                input
                                    .deadline
                                    .saturating_since(now)
                                    .min(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME),
                            )
                            .await
                            .map_err(domain)?
                    }
                };
                let args = rtk_codec::to_vec(&input.args)
                    .map_err(|_| Error::malformed("request arguments"))?;
                let audience = if input.targets.is_empty() {
                    Audience::ThreadSubscribers
                } else {
                    Audience::Principals(input.targets.into_iter().collect::<BTreeSet<_>>())
                };
                endpoint
                    .endpoint()
                    .request_with_contract_idempotent(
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
                        Some(input.request),
                        input.idempotency_key,
                        intent,
                        input.independently_reproducible_evidence,
                    )
                    .await
                    .map_err(domain)?
            };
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
            let mut view = view(snapshot);
            let evidence = endpoint
                .endpoint()
                .acceptance_evidence(input.space, input.request)
                .await
                .map_err(domain)?;
            if let Some(evidence) = evidence {
                view.accepted = true;
                view.state = if evidence.dispute_closed {
                    rtk_api::dto::RequestStateView::DisputeClosed
                } else {
                    rtk_api::dto::RequestStateView::Accepted
                };
            }
            crate::api::completed(operation, view)
        }
        (OperationId::Accept, Request::Accept(input)) => {
            let mut evidence = Vec::new();
            for item in input.evidence {
                evidence.push(match item {
                    rtk_api::dto::EvidenceRef::Message(reference) => {
                        rtk_delivery::AcceptanceEvidence::Message(reference)
                    }
                    rtk_api::dto::EvidenceRef::TestOutput(reference) => {
                        rtk_delivery::AcceptanceEvidence::TestOutput(reference)
                    }
                    rtk_api::dto::EvidenceRef::ArtifactHash(hash) => {
                        rtk_delivery::AcceptanceEvidence::ArtifactHash(hash)
                    }
                    rtk_api::dto::EvidenceRef::Locator(locator) => {
                        rtk_delivery::AcceptanceEvidence::Locator(
                            locator
                                .decode()
                                .map_err(|_| Error::malformed("acceptance locator"))?,
                        )
                    }
                });
            }
            let outbox = endpoint
                .endpoint()
                .accept_result(input.space, input.request, evidence)
                .await
                .map_err(domain)?;
            endpoint
                .sequencer()
                .await?
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "accepted request"))?;
            let mut view = view(snapshot);
            view.accepted = true;
            view.state = rtk_api::dto::RequestStateView::Accepted;
            crate::api::completed(operation, view)
        }
        (OperationId::Claim, Request::Claim(input))
        | (OperationId::ClaimRenew, Request::ClaimRenew(input)) => {
            if input.lease != rtk_sdk::CLAIM_LEASE {
                return unavailable(operation, "custom claim lease is not supported by the SDK");
            }
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            let generation = input.generation.unwrap_or_else(|| {
                if operation == OperationId::ClaimRenew {
                    snapshot.claim.map_or(Generation(1), |claim| claim.1)
                } else {
                    snapshot
                        .claim
                        .and_then(|claim| claim.1.next())
                        .unwrap_or(Generation(1))
                }
            });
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
            let current = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .and_then(|request| request.claim)
                .filter(|claim| claim.0 == endpoint.device() && claim.1 == generation)
                .ok_or_else(|| Error::refused(Outcome::Fenced, "claim projection"))?;
            crate::api::completed(
                operation,
                rtk_api::dto::ClaimResult {
                    request: input.request,
                    executor: endpoint.principal(),
                    generation,
                    expires: current.2.saturating_add(rtk_sdk::CLAIM_LEASE),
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
            if !snapshot
                .claim
                .is_some_and(|claim| claim.0 == endpoint.device() && claim.1 == input.generation)
            {
                return Err(Error::refused(Outcome::Fenced, "result claim generation"));
            }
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
            false,
        ),
        Some((ResultStatus::Failed(outcome), message)) => (
            rtk_api::dto::RequestStateView::OperationallyClosed,
            Some(outcome),
            Some(message),
            false,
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
