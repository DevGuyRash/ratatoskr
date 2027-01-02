//! Reporting a message to a space's moderator, and receiving reports (PRD §9.4).
use super::*;
use rtk_api::dto::{
    Page, ReportPreserved, ReportRecipientView, ReportSummary, ReportView, ReportedMessageView,
    ReportingState, ReportingView,
};
use rtk_sdk::{EncryptedReport, ReportDraft, ReportPlan};
use rtk_types::{DurationMs, MessageRef, PrincipalId};

const SEQUENCED: std::time::Duration = std::time::Duration::from_secs(20);

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    match (operation, request) {
        (OperationId::Report, Request::Report(input)) => {
            let space = input
                .messages
                .first()
                .ok_or_else(|| Error::malformed("report messages"))?
                .space;
            report(
                input,
                endpoint,
                runtime.sequencer_for(space).await?,
                &context.changes,
            )
            .await
        }
        (OperationId::ReportOffer, Request::ReportOffer(input)) => {
            endpoint
                .offer_reports(
                    input.space,
                    input.host_operated,
                    input.retention,
                    input.expires,
                    input.onward_policy,
                )
                .await
                .map_err(domain)?;
            changed(&context);
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::ReportDeclare, Request::ReportDeclare(input)) => {
            let queued = match endpoint
                .declare_moderator(input.space, input.moderator)
                .await
            {
                Ok(queued) => queued,
                Err(error) if error.outcome() == Outcome::NotFound => {
                    return crate::api::reported(
                        operation,
                        Outcome::NotFound,
                        None,
                        Some(
                            "PRD §9.4: that member made no offer that is still open; `rtk report offer` on their device makes one",
                        ),
                    );
                }
                Err(error) => return Err(domain(error)),
            };
            changed(&context);
            // Every member holds `report` while a moderator is declared, at the sequencer too.
            super::governance::change_answer(operation, &runtime, input.space, queued).await
        }
        (OperationId::ReportRecipients, Request::ReportRecipients(input)) => {
            let policy = endpoint.managed_policy(input.space).await.map_err(domain)?;
            let (state, moderator) = match policy.reporting() {
                rtk_sdk::Reporting::Off => (ReportingState::Off, None),
                rtk_sdk::Reporting::NoModerator => (ReportingState::NoModerator, None),
                rtk_sdk::Reporting::To(recipient) => (
                    ReportingState::On,
                    Some(recipient_view(&recipient.statement)),
                ),
            };
            crate::api::completed(
                operation,
                ReportingView {
                    space: input.space,
                    state,
                    moderator,
                    offers: endpoint
                        .report_offers(input.space)
                        .await
                        .map_err(domain)?
                        .iter()
                        .map(recipient_view)
                        .collect(),
                },
            )
        }
        (OperationId::ReportPreserve, Request::ReportPreserve(input)) => {
            match preserve(&runtime, input.message).await? {
                Ok(packet) => crate::api::completed(
                    operation,
                    ReportPreserved {
                        message: packet.source,
                        until: packet.expires,
                    },
                ),
                Err(outcome) => crate::api::reported(operation, outcome, None, None),
            }
        }
        (OperationId::ReportList, Request::ReportList(input)) => {
            let spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.spaces().await.map_err(domain)?,
            };
            let mut reports = Vec::new();
            for space in spaces {
                reports.extend(
                    endpoint
                        .received_reports(space)
                        .await
                        .map_err(domain)?
                        .iter()
                        .map(summary),
                );
            }
            let page: Page<ReportSummary> = super::thread::page(reports, &input)?;
            crate::api::completed(operation, page)
        }
        (OperationId::ReportRead, Request::ReportRead(input)) => {
            let space = input.message.space;
            let report = if endpoint
                .retired_destination(space)
                .await
                .map_err(domain)?
                .is_some()
            {
                // A new space cannot answer for the retired space's reports.
                endpoint.read_report(input.message).await
            } else {
                runtime
                    .sequencer_for(space)
                    .await?
                    .read_report(input.message)
                    .await
            }
            .map_err(domain)?;
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Client,
                "checked the evidence for a report",
                space
            );
            crate::api::completed(operation, read(endpoint, report)?)
        }
        _ => Err(Error::malformed("report operation mismatch")),
    }
}

fn changed(context: &DispatchContext) {
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
}
fn recipient_view(recipient: &rtk_sdk::ReportRecipient) -> ReportRecipientView {
    ReportRecipientView {
        principal: recipient.principal,
        device: recipient.device,
        host_operated: recipient.host_operated,
        onward_policy: recipient.onward_policy.clone(),
        retention: recipient.retention,
        expires: recipient.expires,
    }
}
fn summary(entry: &rtk_sdk::HistoryEntry) -> ReportSummary {
    ReportSummary {
        report: entry.message,
        reporter: entry.sender,
        at: entry.at,
    }
}

fn read(endpoint: &rtk_sdk::Endpoint, report: rtk_sdk::ReceivedReport) -> Result<ReportView> {
    let messages = report
        .items
        .into_iter()
        .map(|item| {
            let mut view = ReportedMessageView {
                message: item.message,
                context: item.context,
                verified: false,
                evidence: None,
                sender_device: None,
                content: None,
                use_policy: None,
                refused: None,
            };
            match item.verified {
                Ok(proved) => {
                    view.verified = true;
                    view.evidence = Some(proved.evidence);
                    view.use_policy = proved.use_policy;
                    view.sender_device = Some(proved.sender_device);
                    view.content = proved
                        .body
                        .map(|body| {
                            // A copy the reporter disclosed: history here, whatever it asks.
                            endpoint.archived_view(rtk_sdk::HistoricalMessage {
                                message: proved.entry.message,
                                author: proved.entry.sender,
                                on_behalf_of: proved.on_behalf_of,
                                thread: proved.entry.thread,
                                kind: proved.entry.kind,
                                at: proved.entry.at,
                                host_readable: Some(proved.entry.host_readable),
                                body,
                            })
                        })
                        .transpose()
                        .map_err(domain)?;
                }
                Err(outcome) => view.refused = Some(outcome),
            }
            Ok(view)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ReportView {
        summary: summary(&report.entry),
        reason: report.reason,
        messages,
        limits: rtk_sdk::REPORTING_LIMITS.into(),
    })
}

/// Journal and deliver a franked report only to its declared moderator.
async fn report(
    input: rtk_api::dto::ReportRequest,
    endpoint: &rtk_sdk::Endpoint,
    client: Arc<rtk_sdk::BrokerClient>,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    match report_to(input, endpoint, client, changes).await {
        Err(error) if error.outcome() == Outcome::TargetBurned => Err(Error::refused(
            Outcome::BurnedBeforeDelivery,
            "report source burned before delivery",
        )),
        other => other,
    }
}

async fn report_to(
    input: rtk_api::dto::ReportRequest,
    endpoint: &rtk_sdk::Endpoint,
    client: Arc<rtk_sdk::BrokerClient>,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    let space = input
        .messages
        .first()
        .ok_or_else(|| Error::malformed("report messages"))?
        .space;
    let selected: Vec<_> = input.messages.iter().chain(&input.context).collect();
    let distinct: std::collections::BTreeSet<_> =
        selected.iter().map(|message| message.seq).collect();
    if selected.len() > rtk_sdk::MAX_REPORTED
        || distinct.len() != selected.len()
        || selected.iter().any(|message| message.space != space)
        || input.reason.len() > rtk_sdk::MAX_REASON
    {
        return Err(Error::malformed("report selection"));
    }
    let intent = super::message::intent_digest(OperationId::Report, &input)?;
    let mut bundle = ReportDraft {
        reason: input.reason,
        reported: Vec::new(),
        context: Vec::new(),
    };
    for (messages, packets) in [
        (input.messages, &mut bundle.reported),
        (input.context, &mut bundle.context),
    ] {
        for message in messages {
            match seal(endpoint, &client, message, input.moderator, false, intent).await? {
                Ok(packet) => packets.push(packet),
                Err(outcome) => {
                    return crate::api::reported(OperationId::Report, outcome, None, None);
                }
            }
        }
    }
    let id = endpoint
        .send_report_packets(space, input.moderator, bundle, request_id(&intent)?, intent)
        .await
        .map_err(domain)?;
    client.wait_accepted(id, SEQUENCED).await.map_err(domain)?;
    let message = endpoint.sent_ref(id).await.map_err(domain)?;
    changes.send_modify(|value| *value = value.wrapping_add(1));
    crate::api::completed(
        OperationId::Report,
        rtk_api::dto::SendResult {
            idempotency_key: None,
            message,
            requested: rtk_types::WakeLevel::None,
            granted: rtk_types::WakeLevel::None,
            wake_outcome: None,
        },
    )
}

fn request_id(digest: &[u8; 32]) -> Result<rtk_types::RequestId> {
    Ok(rtk_types::RequestId::from_bytes(
        digest[..16]
            .try_into()
            .map_err(|_| Error::malformed("report key"))?,
    ))
}

/// Seal one message to the moderator as a journaled disclosure of its own (§7.10). The inner
/// error is the outcome of a disclosure that was not completed.
async fn seal(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    message: MessageRef,
    moderator: PrincipalId,
    preserve: bool,
    intent: [u8; 32],
) -> Result<std::result::Result<EncryptedReport, Outcome>> {
    let plan = ReportPlan {
        source: message,
        preserve,
    };
    let system = endpoint
        .report_system_to(plan.clone(), moderator)
        .await
        .map_err(domain)?;
    let space = message.space;
    // A packet is good for one recipient and its retention. After that the message is sealed anew,
    // where a repetition would be answered with the old packet.
    let to = system.recipient();
    let period = endpoint.now().as_millis() / to.retention.as_millis().max(1);
    let intent = rtk_crypto::sha256(
        &rtk_codec::to_vec(&(intent, message, to.device, period))
            .map_err(|_| Error::malformed("report intent"))?,
    );
    let lifetime = DurationMs::from_mins(10);
    let capability = endpoint
        .request_capability(space, rtk_sdk::REPORT_OPERATION.into(), lifetime)
        .await
        .map_err(domain)?;
    let info = endpoint.space_info(space).await.map_err(domain)?;
    let (id, request) = endpoint
        .request_idempotent(
            rtk_sdk::RequestSpec {
                space,
                thread: info.main_thread,
                op: rtk_sdk::REPORT_OPERATION.into(),
                args: rtk_codec::to_vec(&plan).map_err(|_| Error::malformed("report plan"))?,
                capability,
                deadline: endpoint.now().saturating_add(lifetime),
                parent: None,
                audience: rtk_proto::Audience::ThreadSubscribers,
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
            },
            request_id(&intent)?,
            intent,
        )
        .await
        .map_err(domain)?;
    client.wait_accepted(id, SEQUENCED).await.map_err(domain)?;
    let runner = rtk_sdk::EffectRunner::new(endpoint.clone());
    if endpoint
        .owned_claim_generation(space, request)
        .await
        .map_err(domain)?
        .is_none()
    {
        runner
            .claim(client, space, request, rtk_types::Generation(1))
            .await
            .map_err(domain)?;
    }
    Ok(
        match runner
            .run(client, space, request, &system)
            .await
            .map_err(domain)?
        {
            rtk_sdk::EffectOutcome::Done { response, .. } => {
                Ok(rtk_codec::from_slice(&response.body)
                    .map_err(|_| Error::malformed("report packet"))?)
            }
            rtk_sdk::EffectOutcome::OutcomeUnknown { reason } => {
                Err(Outcome::OutcomeUnknown { reason })
            }
            _ => Err(Outcome::Failed),
        },
    )
}

/// Seal a message to the moderator and keep only that (§9.4). A copy sealed before is answered as
/// it is.
async fn preserve(
    runtime: &EndpointRuntime,
    message: MessageRef,
) -> Result<std::result::Result<EncryptedReport, Outcome>> {
    let endpoint = runtime.endpoint();
    if let Ok(packet) = endpoint.preserved_report(message).await {
        return Ok(Ok(packet));
    }
    let Some(moderator) = endpoint.preservable(message).await.map_err(domain)? else {
        return Ok(Err(Outcome::PolicyDenied));
    };
    let client = runtime.sequencer_for(message.space).await?;
    let intent = super::message::intent_digest(OperationId::ReportPreserve, &message)?;
    seal(endpoint, &client, message, moderator, true, intent).await
}

/// Before a message burns: whether it can still be reported afterwards is decided now (§9.4). A
/// caller that was not asked yet is asked, which is the answer returned here.
pub(super) async fn before_burn(
    operation: OperationId,
    runtime: &EndpointRuntime,
    messages: &[MessageRef],
    keep: Option<bool>,
) -> Result<Option<Value>> {
    if messages.is_empty() || keep == Some(false) {
        return Ok(None);
    }
    // An ack can retire both a register value and its replacement. Name every
    // eligible message before asking for one decision covering the set.
    let mut offers = Vec::new();
    for &message in messages {
        if runtime
            .endpoint()
            .preservable(message)
            .await
            .map_err(domain)?
            .is_some()
        {
            offers.push(message);
        }
    }
    if keep == Some(true) {
        // An explicit preservation request must not silently succeed when
        // reporting is unavailable. Already sealed reports are idempotent.
        let requested = if offers.is_empty() { messages } else { &offers };
        for &message in requested {
            if let Err(outcome) = preserve(runtime, message).await? {
                return crate::api::reported(operation, outcome, None, Some(
                    "PRD §9.4: this message could not be preserved for a report from here; nothing was burned",
                )).map(Some);
            }
        }
        return Ok(None);
    }
    if offers.is_empty() {
        return Ok(None);
    }
    let targets = offers
        .iter()
        .map(|m| format!("sequence {}", m.seq.0))
        .collect::<Vec<_>>()
        .join(", ");
    let reason = format!(
        "PRD §9.4: after burning, you cannot report {targets}. Nothing was burned. Repeat with `preserve_for_report` true to keep a moderator-only copy of each listed message, or false to decline."
    );
    crate::api::reported(operation, Outcome::Malformed, None, Some(&reason)).map(Some)
}
