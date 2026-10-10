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
        (OperationId::Preflight, Request::Preflight(_)) => {
            diagnostics_unavailable(operation, "preflight policy snapshot assembly")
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

async fn explain(
    operation: OperationId,
    input: rtk_api::dto::ExplainRequest,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let rtk_api::dto::ExplainTarget::Message(message) = input.target.clone() else {
        return diagnostics_unavailable(operation, "explain target assembler");
    };
    let Some(entry) = endpoint
        .endpoint()
        .history_entry(message)
        .await
        .map_err(domain)?
    else {
        return Err(Error::refused(Outcome::NotFound, "explain message"));
    };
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
    match entry.status {
        HistoryStatus::Validated | HistoryStatus::Own => lifecycle.push(rtk_api::dto::TraceStep {
            stage: rtk_api::dto::TraceStage::Validated,
            at: entry.at,
            outcome: None,
        }),
        HistoryStatus::Denied(outcome) => denials.push(rtk_api::dto::DenialTrace {
            outcome,
            published_reason: None,
        }),
        HistoryStatus::Burned => lifecycle.push(rtk_api::dto::TraceStep {
            stage: rtk_api::dto::TraceStage::Validated,
            at: entry.at,
            outcome: Some(Outcome::TargetBurned),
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
            wake: None,
            denials,
            budgets: Vec::new(),
            attempts: Vec::new(),
            outcomes: Vec::new(),
            authority: Vec::new(),
            burns: Vec::new(),
            delegations: Vec::new(),
            generation: None,
            role_version: None,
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
    let mut lookup = input.clone();
    lookup.after = None;
    let mut values = state_values(endpoint, &lookup).await?;
    values
        .drain(..)
        .find(|value| value.seq == current.seq)
        .ok_or_else(|| Error::refused(Outcome::NotVisible, "register value"))
}

async fn state_values(
    endpoint: &crate::endpoint::EndpointRuntime,
    input: &rtk_api::dto::StateReadRequest,
) -> Result<Vec<rtk_api::dto::StateValue>> {
    let mut values = Vec::new();
    for entry in endpoint
        .endpoint()
        .history(input.space)
        .await
        .map_err(domain)?
    {
        if entry.kind != rtk_types::Kind::State
            || !matches!(entry.status, HistoryStatus::Validated | HistoryStatus::Own)
        {
            continue;
        }
        if input.after.is_some_and(|after| entry.message.seq <= after) {
            continue;
        }
        let message = match endpoint.endpoint().visible_message(entry.message).await {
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
