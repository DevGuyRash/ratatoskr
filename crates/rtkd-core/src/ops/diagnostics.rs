use super::*;

use rtk_proto::Payload;
use rtk_sdk::{HistoryStatus, VisibleMessage};

fn diagnostics_unavailable(operation: OperationId, reason: &'static str) -> Result<Value> {
    crate::api::reported(operation, Outcome::TargetUnavailable, None, Some(reason))
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match (operation, request) {
        (OperationId::Pair, Request::Pair(_)) => crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no-vetting-record:cpace"),
        ),
        (OperationId::Evidence, Request::Evidence(_)) => {
            let configuration = context.config.get()?.toml;
            let mut identity = b"rtkd.evidence-manifest/1".to_vec();
            identity.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
            identity.extend_from_slice(configuration.as_bytes());
            let manifest =
                rtk_labels::EvidenceManifest::new(rtk_crypto::sha256(&identity), configuration);
            crate::api::completed(operation, rtk_api::dto::EvidenceResult { manifest })
        }
        (OperationId::Explain, Request::Explain(input)) => {
            explain(operation, input, &context).await
        }
        (OperationId::Preflight, Request::Preflight(input)) => {
            preflight(operation, input, &context).await
        }
        (OperationId::Rehearse, Request::Rehearse(_)) => {
            diagnostics_unavailable(operation, "rehearsal harness is linked by the CLI surface")
        }
        (OperationId::StateRead, Request::StateRead(input))
        | (OperationId::StateWatch, Request::StateWatch(input)) => {
            let endpoint = context.endpoint()?;
            let value = current_value(&endpoint, &input).await?;
            crate::api::completed(operation, value)
        }
        (OperationId::StateWrite, Request::StateWrite(input)) => {
            let endpoint = context.endpoint()?;
            let info = endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?;
            let value = rtk_codec::to_vec(&input.write.value)
                .map_err(|_| Error::malformed("register value"))?;
            endpoint
                .endpoint()
                .write_register(
                    input.space,
                    info.main_thread,
                    input.write.register,
                    value,
                    input.write.if_seq,
                )
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::StateHistory, Request::StateHistory(input)) => {
            if !(1..=rtk_api::dto::MAX_PAGE_ITEMS).contains(&input.limit) {
                return Err(Error::malformed("state history limit"));
            }
            let endpoint = context.endpoint()?;
            let mut values = state_values(&endpoint, &input).await?;
            let next_cursor = if values.len() > input.limit as usize {
                values.truncate(input.limit as usize);
                values.last().map(|value| value.seq.0.to_string())
            } else {
                None
            };
            crate::api::completed(
                operation,
                rtk_api::dto::Page {
                    items: values,
                    next_cursor,
                },
            )
        }
        _ => unavailable(operation, "diagnostic operation mismatch"),
    }
}

async fn preflight(
    operation: OperationId,
    input: rtk_api::dto::PreflightRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    preflight_endpoint(operation, input, endpoint.endpoint()).await
}

/// Endpoint-owned preflight used by the daemon's local API driver.
pub async fn preflight_endpoint(
    operation: OperationId,
    input: rtk_api::dto::PreflightRequest,
    endpoint: &rtk_sdk::Endpoint,
) -> Result<Value> {
    if operation != OperationId::Preflight {
        return Err(Error::malformed("preflight operation"));
    }

    let rtk_api::dto::PreflightAction::Send(send) = input.action else {
        return diagnostics_unavailable(
            operation,
            "non-send preflight requires its operation owner's authenticated policy snapshot",
        );
    };
    let quote = if send.quote.is_some() {
        Some(
            send.reply_to
                .ok_or_else(|| Error::malformed("quote requires reply target"))?,
        )
    } else {
        None
    };
    let preview = endpoint
        .preflight_send(rtk_sdk::SendPreviewInput {
            space: send.space,
            thread: send.thread,
            wake: send.wake,
            wake_targets: send.wake_targets.into_iter().collect(),
            burn: send.burn.map(|triggers| rtk_proto::HeaderBurnClass {
                triggers: rtk_types::BurnClass::new(triggers),
                hide_until_floor: false,
            }),
            quote,
        })
        .await
        .map_err(domain)?;
    let recipients = preview
        .info
        .members
        .iter()
        .map(|principal| rtk_api::dto::RecipientPrediction {
            principal: *principal,
            reached: rtk_api::dto::Prediction::Unknown,
            flagged: rtk_api::dto::Prediction::Unknown,
            wake: None,
            outcome: Some(Outcome::Unknown),
        })
        .collect();
    crate::api::completed(
        operation,
        rtk_api::dto::PreflightResult {
            snapshot: rtk_api::dto::PolicySnapshotId(preview.snapshot),
            cached_only: true,
            advisory: true,
            label: preview.info.label,
            open_paths: preview.open_paths,
            label_history: Vec::new(),
            destinations: preview.destinations,
            recipients,
            burn_conflicts: preview.burn_conflicts,
            registration: None,
            secrets: Vec::new(),
            aggregate_rate: None,
            effect: rtk_types::EffectClass::E1,
            approval_required: false,
            ceremony_required: preview.ceremony_required,
            unavailable: Vec::new(),
            template_policy: None,
        },
    )
}

async fn explain(
    operation: OperationId,
    input: rtk_api::dto::ExplainRequest,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    explain_endpoint(operation, input, endpoint.endpoint()).await
}

/// Endpoint-owned explain used by the daemon's local API driver.
pub async fn explain_endpoint(
    operation: OperationId,
    input: rtk_api::dto::ExplainRequest,
    endpoint: &rtk_sdk::Endpoint,
) -> Result<Value> {
    if operation != OperationId::Explain {
        return Err(Error::malformed("explain operation"));
    }

    let message = match &input.target {
        rtk_api::dto::ExplainTarget::Message(message)
        | rtk_api::dto::ExplainTarget::Wake(message) => *message,
        rtk_api::dto::ExplainTarget::Request(request) => endpoint
            .request_trace_message(*request)
            .await
            .map_err(domain)?,
        rtk_api::dto::ExplainTarget::Locator(locator) => match endpoint
            .resolve_locator_artifact(locator.decode().map_err(|_| Error::malformed("locator"))?)
            .await
            .map_err(domain)?
        {
            rtk_sdk::LocatorResolution::Resolved(message) => message,
            rtk_sdk::LocatorResolution::Superseded { latest, .. } => latest,
            _ => {
                return diagnostics_unavailable(
                    operation,
                    "space and thread locator trace assembler",
                );
            }
        },
        _ => return diagnostics_unavailable(operation, "explain target assembler"),
    };
    let trace = endpoint.message_trace(message).await.map_err(domain)?;
    let entry = &trace.entry;
    let mut lifecycle = vec![
        rtk_api::dto::TraceStep {
            stage: rtk_api::dto::TraceStage::Accepted,
            at: entry.at,
            outcome: None,
        },
        rtk_api::dto::TraceStep {
            stage: rtk_api::dto::TraceStage::Sequenced,
            at: entry.at,
            outcome: None,
        },
        rtk_api::dto::TraceStep {
            stage: rtk_api::dto::TraceStage::Delivered,
            at: entry.at,
            outcome: None,
        },
    ];
    let mut denials = Vec::new();
    match &entry.status {
        HistoryStatus::Validated | HistoryStatus::Own => lifecycle.push(rtk_api::dto::TraceStep {
            stage: rtk_api::dto::TraceStage::Validated,
            at: entry.at,
            outcome: None,
        }),
        HistoryStatus::Denied(outcome) => denials.push(rtk_api::dto::DenialTrace {
            outcome: outcome.clone(),
            published_reason: None,
        }),
        HistoryStatus::Burned => denials.push(rtk_api::dto::DenialTrace {
            outcome: Outcome::TargetBurned,
            published_reason: None,
        }),
        HistoryStatus::Commit
        | HistoryStatus::HistoryOnly
        | HistoryStatus::NotAddressed
        | HistoryStatus::Withheld => {}
    }
    let mermaid = input.diagram.then(|| {
        let mut diagram = String::from("flowchart TD\n");
        for (index, step) in lifecycle.iter().enumerate() {
            let next = index + 1;
            diagram.push_str(&format!("s{index}[\"{:?}\"]", step.stage));
            if next < lifecycle.len() {
                diagram.push_str(&format!(" --> s{next}"));
            }
            diagram.push('\n');
        }
        diagram
    });
    crate::api::completed(
        operation,
        rtk_api::dto::ExplainResult {
            target: input.target,
            lifecycle,
            wake: Some(rtk_api::dto::WakeTrace {
                requested: trace.requested,
                granted: trace.granted,
                tier: None,
            }),
            denials,
            budgets: Vec::new(),
            attempts: Vec::new(),
            outcomes: Vec::new(),
            authority: Vec::new(),
            burns: Vec::new(),
            delegations: Vec::new(),
            generation: Some(trace.generation),
            role_version: Some(trace.policy_generation),
            registration: None,
            secret: None,
            controller: None,
            revocation: None,
            key: None,
            bounds: Vec::new(),
            mermaid,
        },
    )
}

async fn current_value(
    endpoint: &crate::endpoint::EndpointRuntime,
    input: &rtk_api::dto::StateReadRequest,
) -> Result<rtk_api::dto::StateValue> {
    let current = endpoint
        .endpoint()
        .register(input.space, input.register.clone())
        .await
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "register"))?;
    let reference = endpoint
        .endpoint()
        .register_history_refs(
            input.space,
            input.register.clone(),
            Some(rtk_types::Seq(current.seq.0.saturating_sub(1))),
            1,
        )
        .await
        .map_err(domain)?
        .into_iter()
        .find(|reference| reference.seq == current.seq)
        .ok_or_else(|| Error::refused(Outcome::NotVisible, "register value"))?;
    let message = endpoint
        .endpoint()
        .visible_message(reference)
        .await
        .map_err(domain)?;
    state_value(input.space, &input.register, &message)?
        .ok_or_else(|| Error::refused(Outcome::NotVisible, "register value"))
}

async fn state_values(
    endpoint: &crate::endpoint::EndpointRuntime,
    input: &rtk_api::dto::StateReadRequest,
) -> Result<Vec<rtk_api::dto::StateValue>> {
    let mut values = Vec::new();
    let mut after = input.after;
    loop {
        let references = endpoint
            .endpoint()
            .register_history_refs(
                input.space,
                input.register.clone(),
                after,
                input.limit as usize + 1,
            )
            .await
            .map_err(domain)?;
        if references.is_empty() {
            break;
        }
        for reference in references {
            after = Some(reference.seq);
            let message = match endpoint.endpoint().visible_message(reference).await {
                Ok(message) => message,
                Err(error)
                    if matches!(
                        error.outcome(),
                        Outcome::NotVisible | Outcome::TargetBurned | Outcome::BurnedBeforeDelivery
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(domain(error)),
            };
            if let Some(value) = state_value(input.space, &input.register, &message)? {
                values.push(value);
                if values.len() > input.limit as usize {
                    return Ok(values);
                }
            }
        }
    }
    values.sort_by_key(|value| value.seq);
    Ok(values)
}

fn state_value(
    space: rtk_types::SpaceId,
    register: &str,
    message: &VisibleMessage,
) -> Result<Option<rtk_api::dto::StateValue>> {
    let Payload::State(write) = &message.payload else {
        return Ok(None);
    };
    if write.register != register {
        return Ok(None);
    }
    Ok(Some(rtk_api::dto::StateValue {
        space,
        register: write.register.clone(),
        seq: message.message.seq,
        author: message.author,
        value: write.value.clone(),
    }))
}
