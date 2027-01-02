use super::*;
use rtk_proto::Audience;
use rtk_sdk::{EffectRunner, RequestSnapshot, RequestSpec};
use rtk_types::{Generation, WakeLevel};
use rtk_wake::WakeRequest;
use std::time::Duration;

pub(super) const FENCED: &str = "Stop work. Check the device, generation and expiry with rtk request get --args using space and request. Never retry a stale generation.";
const BROKER_WAIT: Duration = Duration::from_secs(30);

/// A request names one audience. Only an explicit wake asks to activate its members (§6.3).
pub(super) async fn routing(
    preview: Option<&rtk_sdk::Endpoint>,
    input: &rtk_api::dto::RequestSubmitRequest,
) -> Result<(Audience, WakeRequest)> {
    if let Some(role) = &input.role {
        if !input.targets.is_empty() {
            return Err(Error::malformed("choose role or targets"));
        }
        // Submission resolves this inside the queue transaction, after the retry lookup.
        return match preview {
            Some(endpoint) => endpoint
                .preview_role_request(input.space, role.clone(), input.wake)
                .await
                .map_err(domain),
            None => Ok((Audience::ThreadSubscribers, WakeRequest::none())),
        };
    }
    let wake = if input.wake == WakeLevel::None {
        WakeRequest::none()
    } else {
        if input.targets.is_empty() {
            return Err(Error::refused(
                Outcome::HeaderMismatch,
                "a request wake needs at least one principal in targets",
            ));
        }
        WakeRequest::new(input.wake, input.targets.iter().copied()).map_err(domain)?
    };
    let audience = if input.targets.is_empty() {
        Audience::ThreadSubscribers
    } else {
        Audience::Principals(input.targets.iter().copied().collect())
    };
    Ok((audience, wake))
}

/// Dispatch the request lifecycle through the endpoint's typed request machine. The daemon owns
/// only DTO translation and waits for the broker acknowledgment; claim fencing, ancestry and
/// result validation stay in `rtk-sdk`/`rtk-broker`.
pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::RequestSubmit, Request::RequestSubmit(input)) => {
            // One JSON value is one intent, whatever its key order or number spelling.
            let args = rtk_sdk::canonical_json(&input.args).map_err(domain)?;
            // The preferred request ID is selected on the first submission; it is not a
            // different logical intent when a retry supplies a fresh ID (§10.1, §10.3).
            let fields = (
                input.space,
                input.thread,
                &input.operation,
                &args,
                &input.capability_ref,
                input.parent_request,
                input.deadline,
                input.wake,
                &input.targets,
            );
            let intent = if let Some(role) = &input.role {
                super::message::intent_digest(
                    operation,
                    &(
                        fields,
                        role,
                        input.independently_reproducible_evidence,
                        &input.budget_claim,
                    ),
                )?
            } else if let Some(claim) = &input.budget_claim {
                super::message::intent_digest(
                    operation,
                    &(fields, input.independently_reproducible_evidence, claim),
                )?
            } else if input.independently_reproducible_evidence {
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
                let (audience, wake) = routing(None, &input).await?;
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
                        let longest = endpoint
                            .endpoint()
                            .security_bounds()
                            .await
                            .map_err(domain)?
                            .longest_token(true);
                        endpoint
                            .endpoint()
                            .request_capability(
                                input.space,
                                input.operation.clone(),
                                input.deadline.saturating_since(now).min(longest),
                            )
                            .await
                            .map_err(domain)?
                    }
                };
                let args = endpoint
                    .endpoint()
                    .encode_arguments(&input.operation, &input.args)
                    .map_err(domain)?;
                endpoint
                    .endpoint()
                    .request_addressed_idempotent(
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
                            wake_targets: wake.wake_targets().clone(),
                        },
                        Some(input.request),
                        input.idempotency_key,
                        intent,
                        rtk_sdk::RequestTerms {
                            independently_reproducible_evidence: input
                                .independently_reproducible_evidence,
                            role: input.role,
                            budget: input.budget_claim.map(|claim| rtk_proto::BudgetClaim {
                                ledger: claim.ledger,
                                amount: claim.amount,
                            }),
                        },
                    )
                    .await
                    .map_err(domain)?
            };
            let client = endpoint.sequencer_for(input.space).await?;
            let remaining = input.deadline.saturating_since(endpoint.endpoint().now());
            let wait = if previous.is_some() {
                BROKER_WAIT
            } else {
                BROKER_WAIT.min(Duration::from_millis(remaining.as_millis()))
            };
            if let Err(error) = client.wait_accepted(outbox, wait).await {
                if error.outcome() == Outcome::DurablyQueued
                    && endpoint.endpoint().now() >= input.deadline
                {
                    return Err(Error::refused(Outcome::TimedOut, "request deadline"));
                }
                return Err(domain(error));
            }
            let mut snapshot = endpoint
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
            // A send replay keeps its original acceptance response; current deadline uncertainty remains queryable through request.get.
            if snapshot.state == rtk_delivery::RequestState::Submitted
                && snapshot.outcome == Some(Outcome::TimedOut)
            {
                snapshot.outcome = Some(Outcome::DurablyQueued);
            }
            let mut submitted = view(snapshot);
            if input.wake != WakeLevel::None {
                let sent = endpoint.endpoint();
                submitted.wake = Some(rtk_api::dto::WakeTrace {
                    requested: input.wake,
                    granted: sent.wake_granted(outbox).await.map_err(domain)?,
                    outcome: sent.wake_outcome(outbox).await.map_err(domain)?,
                    tier: None,
                });
            }
            crate::api::completed(operation, submitted)
        }
        (OperationId::RequestGet, Request::RequestGet(input)) => {
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            let request = match snapshot.message {
                Some(message) => Some(readable(&endpoint, message).await?),
                None => None,
            };
            let result = match &snapshot.result {
                Some((_, message)) => Some(readable(&endpoint, *message).await?),
                None => None,
            };
            crate::api::completed(
                operation,
                rtk_api::dto::RequestDetail {
                    claim: claim_view(&snapshot),
                    status: view(snapshot),
                    request,
                    result,
                },
            )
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
                .sequencer_for(input.space)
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
            crate::api::completed(operation, view(snapshot))
        }
        (OperationId::Claim, Request::Claim(input))
        | (OperationId::ClaimRenew, Request::ClaimRenew(input)) => {
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            let generation = input
                .generation
                .or_else(|| {
                    if operation == OperationId::ClaimRenew {
                        snapshot.claim.map(|claim| claim.1)
                    } else {
                        snapshot.last_generation.next()
                    }
                })
                .ok_or_else(|| Error::refused(Outcome::Fenced, FENCED))?;
            let client = endpoint.sequencer_for(input.space).await?;
            if operation == OperationId::Claim {
                EffectRunner::new(endpoint.endpoint().clone())
                    .claim_for(&client, input.space, input.request, generation, input.lease)
                    .await
                    .map_err(domain)?;
            } else {
                let outbox = endpoint
                    .endpoint()
                    .renew_for(
                        input.space,
                        snapshot.thread,
                        input.request,
                        "renewed".into(),
                        generation,
                        input.lease,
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
                .filter(|request| {
                    request
                        .claim
                        .is_some_and(|claim| claim.0 == endpoint.device() && claim.1 == generation)
                })
                .and_then(|request| request.claim_expires_at)
                .ok_or_else(|| Error::refused(Outcome::Fenced, FENCED))?;
            crate::api::completed(
                operation,
                rtk_api::dto::ClaimResult {
                    request: input.request,
                    executor: endpoint.principal(),
                    generation,
                    expires: current,
                },
            )
        }
        (OperationId::ClaimRelease, Request::ClaimRelease(input)) => {
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            let claim = snapshot
                .claim
                .ok_or_else(|| Error::refused(Outcome::Fenced, FENCED))?;
            let generation = input.generation.unwrap_or(claim.1);
            let id = endpoint
                .endpoint()
                .release_claim(input.space, snapshot.thread, input.request, generation)
                .await
                .map_err(domain)?;
            let seq = endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, rtk_api::dto::Committed { generation, seq })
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
                return Err(Error::refused(Outcome::Fenced, FENCED));
            }
            let output = rtk_sdk::encode_json(&input.result.output).map_err(domain)?;
            let outbox = match endpoint
                .endpoint()
                .result_at(
                    input.space,
                    snapshot.thread,
                    rtk_proto::ResultPayload {
                        request: input.result.request,
                        status: input.result.status,
                        output,
                        possible_duplicates: 0,
                        output_unavailable: false,
                    },
                    input.generation,
                    input.reply_to,
                )
                .await
            {
                Err(rtk_sdk::SdkError::ReplyStopped(_)) => {
                    return crate::api::reported(
                        operation,
                        Outcome::PolicyDenied,
                        None,
                        Some(super::message::REPLIES_STOPPED),
                    );
                }
                result => result.map_err(domain)?,
            };
            let client = endpoint.sequencer_for(input.space).await?;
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
        (OperationId::BudgetApply, Request::BudgetApply(input)) => {
            let command = input
                .command
                .decode()
                .map_err(|_| Error::malformed("budget command"))?;
            if matches!(
                command,
                rtk_delivery::BudgetCommand::ConfirmGenerationEnded { .. }
            ) {
                let caller = context
                    .caller
                    .ok_or_else(|| Error::denied("budget operator required"))?;
                if !context.agents.is_owner(caller.token).await {
                    return Err(Error::denied(
                        "only the installation owner can confirm generation ended",
                    ));
                }
            }
            let view = match command {
                rtk_delivery::BudgetCommand::AllocateSpace {
                    parent,
                    child,
                    space,
                    amount,
                    concurrency,
                } => {
                    let client = endpoint.sequencer().await?;
                    endpoint
                        .endpoint()
                        .allocate_space_budget(&client, parent, child, space, amount, concurrency)
                        .await
                }
                rtk_delivery::BudgetCommand::SettleSpace {
                    space,
                    request,
                    child,
                } => {
                    let client = endpoint.sequencer().await?;
                    endpoint
                        .endpoint()
                        .settle_space_request(&client, space, request, child)
                        .await
                }
                command => endpoint.endpoint().monetary_budget(command).await,
            }
            .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&view).map_err(|_| Error::malformed("budget view"))?,
            )
        }
        (OperationId::BudgetGet, Request::BudgetGet(input)) => {
            let ledger = input
                .ledger
                .decode()
                .map_err(|_| Error::malformed("budget ledger"))?;
            let view = endpoint
                .endpoint()
                .monetary_budget_view(ledger)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&view).map_err(|_| Error::malformed("budget view"))?,
            )
        }
        (OperationId::BudgetBinding, Request::BudgetBinding(input)) => {
            let ledger = input
                .ledger
                .decode()
                .map_err(|_| Error::malformed("budget ledger"))?;
            let view = endpoint
                .endpoint()
                .model_cost_binding(ledger, input.request)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&view).map_err(|_| Error::malformed("budget binding"))?,
            )
        }
        (OperationId::InterruptReports, Request::InterruptReports(input)) => {
            let reports = endpoint
                .endpoint()
                .interrupt_reports(input.message)
                .await
                .map_err(domain)?;
            let reports = reports
                .iter()
                .map(rtk_api::dto::Rce::new)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| Error::malformed("interrupt reports"))?;
            crate::api::completed(operation, reports)
        }
        (OperationId::SafetyApply, Request::SafetyApply(input)) => {
            let command = input
                .command
                .decode()
                .map_err(|_| Error::malformed("safety command"))?;
            let id = endpoint
                .endpoint()
                .safety_control(input.space, command)
                .await
                .map_err(domain)?;
            let seq = endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: Generation(1),
                    seq,
                },
            )
        }
        (OperationId::RequestCancel, Request::RequestCancel(input)) => {
            // Whoever redeemed a join link is no member yet, and its request is this device's alone.
            if let Some(ended) = endpoint
                .endpoint()
                .cancel_redemption(input.space, input.request)
                .await
                .map_err(domain)?
            {
                return crate::api::completed(operation, super::governance::exchange_view(ended));
            }
            let id = endpoint
                .endpoint()
                .safety_control(
                    input.space,
                    rtk_delivery::SafetyCommand::Cancel {
                        request: input.request,
                        cleanup: vec![],
                        reason: input.reason,
                    },
                )
                .await
                .map_err(domain)?;
            endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            crate::api::completed(operation, view(snapshot))
        }
        (OperationId::SafetyGet, Request::SafetyGet(input)) => {
            let view = match (input.request, input.interrupt) {
                (Some(request), None) => endpoint
                    .endpoint()
                    .cancellation(input.space, request)
                    .await
                    .map_err(domain)?
                    .ok_or_else(|| Error::refused(Outcome::NotFound, "cancellation"))?,
                (None, Some(interrupt)) if interrupt.space == input.space => endpoint
                    .endpoint()
                    .cooperative_interrupt(interrupt)
                    .await
                    .map_err(domain)?,
                _ => return Err(Error::malformed("name one safety record")),
            };
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&view).map_err(|_| Error::malformed("safety view"))?,
            )
        }
        (OperationId::RequestForceClose, Request::RequestForceClose(input)) => {
            let client = endpoint.sequencer_for(input.space).await?;
            let report = endpoint
                .endpoint()
                .force_close_request(&client, input.space, input.request)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&report)
                    .map_err(|_| Error::malformed("force-close report"))?,
            )
        }
        (OperationId::RequestForceCloseGet, Request::RequestForceCloseGet(input)) => {
            let report = endpoint
                .endpoint()
                .force_close_report(input.space, input.request)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&report)
                    .map_err(|_| Error::malformed("force-close report"))?,
            )
        }
        (OperationId::RequestConstraintsAdd, Request::RequestConstraintsAdd(input)) => {
            let constraints = input
                .additional
                .decode()
                .map_err(|_| Error::malformed("constraints"))?;
            let id = endpoint
                .endpoint()
                .add_request_constraints(input.space, input.request, constraints.as_set().clone())
                .await
                .map_err(domain)?;
            let seq = endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: Generation(1),
                    seq,
                },
            )
        }
        (OperationId::RequestConstraintsGet, Request::RequestConstraintsGet(input)) => {
            let constraints = endpoint
                .endpoint()
                .inherited_constraints(input.space, input.request)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&constraints)
                    .map_err(|_| Error::malformed("constraints"))?,
            )
        }
        (OperationId::MessageLineage, Request::MessageLineage(input)) => {
            let lineage = endpoint
                .endpoint()
                .body(input.message)
                .await
                .map_err(domain)?
                .lineage;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&lineage)
                    .map_err(|_| Error::malformed("message lineage"))?,
            )
        }
        (OperationId::MessageDerived, Request::MessageDerived(input)) => {
            let id = endpoint
                .endpoint()
                .send_derived(input.space, input.thread, input.text, input.sources)
                .await
                .map_err(domain)?;
            let seq = endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: Generation(1),
                    seq,
                },
            )
        }
        (OperationId::Summarize, Request::Summarize(input)) => {
            let id = endpoint
                .endpoint()
                .summarize(input.space, input.thread, input.sources, input.text)
                .await
                .map_err(domain)?;
            let seq = endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: Generation(1),
                    seq,
                },
            )
        }
        (OperationId::DerivativeConsentPublish, Request::DerivativeConsentPublish(input)) => {
            let id = match endpoint
                .endpoint()
                .publish_derivative_consent(input.space, input.value)
                .await
            {
                Ok(id) => id,
                Err(error) if error.outcome() == Outcome::CeremonyRequired => {
                    // Publishing a projection carries no controller authority (§12.9).
                    return crate::api::reported(
                        operation,
                        Outcome::PolicyDenied,
                        None,
                        Some(
                            "what is published for you in this space is narrower, by your own decision or with your opt-in to a bridge. Only the person who controls this principal widens it again, with `rtk consent widen`",
                        ),
                    );
                }
                Err(error) => return Err(domain(error)),
            };
            let seq = endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::DerivativeConsentView {
                    generation: Generation(1),
                    seq,
                    explanation: match input.value {
                        rtk_proto::DerivativeValue::Allow => {
                            "What you send in this space from now on may leave it: agents may read it through a gateway, and members may quote, cross-post and snapshot it elsewhere and pass it to webhooks. Bridges still need an opt-in of their own."
                        }
                        rtk_proto::DerivativeValue::Deny => {
                            "What you wrote and write in this space may not leave it, nor be quoted in it, so an agent behind a gateway cannot read it either. What you write from now on stays that way for good, and the space's archive does not take it in, so who joins later does not see it. The person who controls this principal opens what comes after with `rtk consent widen`."
                        }
                        rtk_proto::DerivativeValue::WithinSpace => {
                            "What you wrote and write in this space may not leave it, so an agent behind a gateway cannot read it either. The person who controls this principal opens it again with `rtk consent widen`."
                        }
                    }
                    .into(),
                },
            )
        }
        (OperationId::ConsentPublish, Request::ConsentPublish(input)) => {
            let id = endpoint
                .endpoint()
                .publish_contact_consent(input.space)
                .await
                .map_err(domain)?;
            let seq = endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: Generation(1),
                    seq,
                },
            )
        }
        (OperationId::Floor, Request::Floor(input)) => {
            let action = input
                .action
                .decode()
                .map_err(|_| Error::malformed("floor action"))?;
            let client = endpoint.sequencer_for(input.space).await?;
            let result = endpoint
                .endpoint()
                .floor(&client, input.space, action)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&result).map_err(|_| Error::malformed("floor status"))?,
            )
        }
        (OperationId::CoordinationApply, Request::CoordinationApply(input)) => {
            let command = input
                .command
                .decode()
                .map_err(|_| Error::malformed("coordination command"))?;
            let client = endpoint.sequencer_for(input.space).await?;
            if matches!(
                &command,
                rtk_delivery::CoordinationCommand::BeginStep { .. }
            ) {
                // Step execution checks the capability against a live signed revocation feed,
                // including on a newly bootstrapped endpoint whose request was only accepted.
                client.refresh_authority().await.map_err(domain)?;
            }
            let id = endpoint
                .endpoint()
                .coordinate(input.space, command)
                .await
                .map_err(domain)?;
            let accepted = client
                .wait_accepted(id, BROKER_WAIT)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: Generation(1),
                    seq: accepted,
                },
            )
        }
        (OperationId::CoordinationGet, Request::CoordinationGet(input)) => {
            let view = endpoint
                .endpoint()
                .coordination(input.space, input.id)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&view).map_err(|_| Error::malformed("coordination view"))?,
            )
        }
        (OperationId::WaitFor, Request::WaitFor(input)) => {
            let ready = endpoint
                .endpoint()
                .wait_for(input.message, input.dependencies, input.deadline)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, ready)
        }
        (OperationId::HandlingBegin, Request::HandlingBegin(input)) => {
            endpoint
                .sequencer()
                .await?
                .refresh_authority()
                .await
                .map_err(domain)?;
            endpoint
                .endpoint()
                .begin_handling(input.space, input.request)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::HandlingReport, Request::HandlingReport(input)) => {
            let row = endpoint
                .endpoint()
                .report_handling(input.space, input.request, input.generation, input.failure)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Rce::new(&row).map_err(|_| Error::malformed("handling view"))?,
            )
        }
        (OperationId::HandlingGet, Request::HandlingGet(input)) => {
            let row = endpoint
                .endpoint()
                .request_delivery(input.space, input.request)
                .await
                .map_err(domain)?;
            let row = row.ok_or_else(|| Error::refused(Outcome::NotFound, "handling row"))?;
            let row =
                rtk_api::dto::Rce::new(&row).map_err(|_| Error::malformed("handling view"))?;
            crate::api::completed(operation, row)
        }
        (OperationId::OutboxRedrive, Request::OutboxRedrive(input)) => {
            endpoint
                .endpoint()
                .redrive_submission(input.space, input.idempotency_key)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::RequestRedrive, Request::RequestRedrive(input)) => {
            endpoint
                .sequencer()
                .await?
                .refresh_authority()
                .await
                .map_err(domain)?;
            let outbox = endpoint
                .endpoint()
                .redrive_request(input.space, input.request)
                .await
                .map_err(domain)?;
            endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            crate::api::completed(operation, view(snapshot))
        }
        (OperationId::RequestDispute, Request::RequestDispute(input))
        | (OperationId::RequestResolve, Request::RequestResolve(input)) => {
            let outbox = endpoint
                .endpoint()
                .dispute_request_with_evidence(
                    input.space,
                    input.request,
                    input.reason,
                    input
                        .evidence
                        .into_iter()
                        .map(|evidence| {
                            Ok(match evidence {
                                rtk_api::dto::EvidenceRef::Message(m) => {
                                    rtk_delivery::AcceptanceEvidence::Message(m)
                                }
                                rtk_api::dto::EvidenceRef::ArtifactHash(h) => {
                                    rtk_delivery::AcceptanceEvidence::ArtifactHash(h)
                                }
                                rtk_api::dto::EvidenceRef::Locator(l) => {
                                    rtk_delivery::AcceptanceEvidence::Locator(
                                        l.decode()
                                            .map_err(|_| Error::malformed("dispute locator"))?,
                                    )
                                }
                                rtk_api::dto::EvidenceRef::TestOutput(m) => {
                                    rtk_delivery::AcceptanceEvidence::TestOutput(m)
                                }
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                    operation == OperationId::RequestResolve,
                )
                .await
                .map_err(domain)?;
            endpoint
                .sequencer_for(input.space)
                .await?
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
            let snapshot = endpoint
                .endpoint()
                .request_snapshot(input.space, input.request)
                .await
                .map_err(domain)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            crate::api::completed(operation, view(snapshot))
        }
        (OperationId::Reconcile, Request::Reconcile(input)) => {
            let mut found = None;
            for space in endpoint.endpoint().spaces().await.map_err(domain)? {
                if endpoint
                    .endpoint()
                    .request_snapshot(space, input.request)
                    .await
                    .map_err(domain)?
                    .is_some()
                    && found.replace(space).is_some()
                {
                    return Err(Error::refused(
                        Outcome::CasConflict,
                        "ambiguous request ID across spaces",
                    ));
                }
            }
            let space = found.ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
            let client = endpoint.sequencer_for(space).await?;
            let runner = EffectRunner::new(endpoint.endpoint().clone());
            if input.attempt.is_some() {
                // The attempt named may be known from the journal alone. One that cannot be read
                // now is no dead end: `reconcile` then asks a person.
                let _ = client.synchronize_evidence(space).await;
            }
            if let Some(attempt) = input.attempt
                && runner
                    .latest_attempt(space, input.request)
                    .await
                    .map_err(domain)?
                    != Some(attempt)
            {
                return Err(Error::refused(
                    Outcome::NotFound,
                    "attempt does not belong to request",
                ));
            }
            match runner
                .reconcile(&client, space, input.request, input.resolution, input.note)
                .await
            {
                Ok(()) => crate::api::reported(operation, Outcome::DurablyQueued, None, None),
                Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => crate::api::reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(proposal),
                    Some(OWN_DEVICE_DECIDES),
                ),
                Err(error) if error.outcome() == Outcome::CapabilityAbsent => Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "this request has no effect outside the space, so there is nothing to reconcile",
                )),
                Err(error) => Err(domain(error)),
            }
        }
        _ => unavailable(operation, "request operation is not assembled"),
    }
}

/// How a person settles what the evidence does not (§20.1). With one machine there is no way: the
/// gap stays open and in the inbox.
pub(super) const OWN_DEVICE_DECIDES: &str = "PRD §20.1: a person decides this on a device of theirs that no agent can drive. Without one, run `rtk enroll --add-device` here and `rtkd device join` on another machine of yours. Then show the proposal with `rtk proposal get` and confirm it there with `rtkd device confirm`.";

/// A message the request's record names. Its record stays when its content burns, so that is an
/// answer here, not a refusal (§8.7).
async fn readable(
    endpoint: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<rtk_api::dto::ReadableMessage> {
    match super::message::read(endpoint, message).await {
        Ok(view) => Ok(rtk_api::dto::ReadableMessage::Readable {
            message: Box::new(view),
        }),
        Err(error) if super::message::hidden(&error.outcome()) => {
            Ok(rtk_api::dto::ReadableMessage::Unavailable {
                message,
                outcome: error.outcome(),
            })
        }
        Err(error) => Err(error),
    }
}

pub(super) fn claim_view(snapshot: &RequestSnapshot) -> Option<rtk_api::dto::ClaimView> {
    if snapshot.state != rtk_delivery::RequestState::Submitted {
        return None;
    }
    let (device, generation, _) = snapshot.claim?;
    Some(rtk_api::dto::ClaimView {
        device,
        generation,
        expires: snapshot.claim_expires_at?,
    })
}

pub(super) fn view(snapshot: RequestSnapshot) -> rtk_api::dto::RequestView {
    let state = snapshot.state.into();
    let accepted = snapshot.accepted;
    let result = snapshot.result.map(|(_, message)| message);
    let outcome = snapshot
        .outcome
        .filter(|outcome| snapshot.message.is_none() || *outcome != Outcome::DurablyQueued);
    rtk_api::dto::RequestView {
        space: snapshot.space,
        request: snapshot.request,
        state,
        deadline: snapshot.deadline,
        result,
        outcome,
        accepted,
        wake: None,
        waiting: (!snapshot.dispute_resolvers.is_empty()).then(|| {
            let names = snapshot.dispute_resolvers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
            format!("An open dispute holds the evidence. These principals can resolve it with `rtk request resolve` — {names}.")
        }),
    }
}
