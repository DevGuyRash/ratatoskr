use super::message::queued;
use super::*;
use rtk_env::log::{Step, note};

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
        (OperationId::SubscriptionList, Request::SubscriptionList(input)) => {
            let spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.spaces().await.map_err(domain)?,
            };
            let mut items = Vec::new();
            for space in spaces {
                items.extend(
                    endpoint
                        .subscription_offers(space)
                        .await
                        .map_err(domain)?
                        .into_iter()
                        .map(|(thread, offered_by)| rtk_api::dto::SubscriptionOffer {
                            space,
                            thread,
                            offered_by,
                        }),
                );
            }
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::MentionResults, Request::MentionResults(input)) => {
            let thread = super::message::entry(&runtime, input.message).await?.thread;
            let reports: Vec<_> = endpoint
                .mention_results(input.message)
                .await
                .map_err(domain)?
                .into_iter()
                .map(|(principal, result)| rtk_api::dto::MentionReport {
                    principal,
                    outcome: result.outcome(),
                    published_reason: match &result {
                        rtk_sdk::MentionResult::Revealed { reason } => Some(reason.clone()),
                        _ => None,
                    },
                    offer: (result == rtk_sdk::MentionResult::ValidNotDelivered).then_some(
                        rtk_api::dto::SubscriptionRequest {
                            space: input.message.space,
                            thread,
                            principal,
                        },
                    ),
                })
                .collect();
            crate::api::completed(operation, reports)
        }
        (OperationId::MentionPull, Request::MentionPull(input)) => {
            match endpoint
                .allow_mention_pull(input.space, input.principal, input.allow)
                .await
            {
                Ok(()) => crate::api::completed(operation, rtk_api::dto::Empty {}),
                Err(error) if error.outcome() == Outcome::SeparationRequired => {
                    crate::api::reported(
                        operation,
                        Outcome::SeparationRequired,
                        None,
                        Some(
                            "only the person who controls this agent allows this, with `rtk consent allow-pull` and `--agent NAME` for it; or follow the thread",
                        ),
                    )
                }
                Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                    crate::api::reported(operation, Outcome::CeremonyRequired, Some(proposal), None)
                }
                Err(error) => Err(domain(error)),
            }
        }
        (OperationId::QuorumArrange, Request::QuorumArrange(input)) => {
            let spec = rtk_sdk::QuorumWakeSpec {
                space: input.space,
                id: input.quorum,
                target: match input.target {
                    rtk_api::dto::QuorumTarget::Message(message) => {
                        rtk_sdk::QuorumTarget::Message(message)
                    }
                    rtk_api::dto::QuorumTarget::Children(request) => {
                        rtk_sdk::QuorumTarget::Children(request)
                    }
                    rtk_api::dto::QuorumTarget::Request(request) => {
                        rtk_sdk::QuorumTarget::Request(request)
                    }
                },
                required: input.required,
                participants: input.participants.into_iter().collect(),
                deadline: input.deadline,
                wake_targets: input.wake_targets.into_iter().collect(),
                wake: input.wake,
                text: input.text,
            };
            let record = if input.private {
                endpoint.arrange_private_quorum(spec).await
            } else {
                let client = runtime.sequencer_for(input.space).await?;
                endpoint.arrange_quorum(&client, spec).await
            }
            .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::completed(operation, quorum_view(record))
        }
        (OperationId::QuorumList, Request::QuorumList(input)) => {
            let items = endpoint
                .quorums(input.space)
                .await
                .map_err(domain)?
                .into_iter()
                .map(quorum_view)
                .collect();
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::AddressedOnly, Request::AddressedOnly(input)) => {
            endpoint
                .respond_only_when_addressed(input.space, input.enabled)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, rtk_api::dto::Empty {})
        }
        (OperationId::QuietHoursSet, Request::QuietHoursSet(input)) => {
            set_quiet_hours(operation, input, &runtime, &context).await
        }
        (OperationId::QuietHoursGet, Request::QuietHoursGet(_)) => {
            quiet_hours_view(operation, &runtime).await
        }
        (OperationId::NoticeCancel, Request::NoticeCancel(input)) => {
            let thread = super::message::entry(&runtime, input.message).await?.thread;
            queued(
                operation,
                endpoint.cancel_notice(input.message, thread).await,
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
                    observer_principal: view.observer_principal,
                    observer: view.signal.observer,
                    evidence: view.signal.evidence,
                    observation: match view.signal.kind {
                        rtk_sdk::SignalKind::Bounce => Observation::Bounce,
                        rtk_sdk::SignalKind::DefectReport => Observation::DefectReport,
                        rtk_sdk::SignalKind::Quarantine => Observation::Quarantine,
                        rtk_sdk::SignalKind::VerifiedReport => Observation::VerifiedReport,
                    },
                    observed_at: view.signal.observed_at,
                    weight_permille: view.weight_permille(),
                    evidence_available: !view.evidence_unavailable,
                    answered: view.answered,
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
                endpoint
                    .post_notice_payload(input.space, info.main_thread, input.notice)
                    .await,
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
            let mut left_out = 0;
            for space in spaces {
                left_out += endpoint.notices_left_out(space).await.map_err(domain)?;
                for notice in endpoint.notices(space).await.map_err(domain)? {
                    match super::message::read_endpoint(endpoint, notice.message).await {
                        Ok(message) => items.push(message),
                        Err(error) if super::message::hidden(&error.outcome()) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            items.sort_by_key(|item| (item.at, item.message.space, item.message.seq));
            let page = super::thread::page(items, &input)?;
            if left_out > 0 {
                return crate::api::done_but(
                    operation,
                    page,
                    &format!(
                        "Notices from before this device came that are in force and are not in this list: {left_out}. They quote what was said before, or have a file that ends by itself, so nobody could hand them over. Whoever posted one can post it again."
                    ),
                );
            }
            crate::api::completed(operation, page)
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

fn quorum_view(record: rtk_sdk::QuorumRecord) -> rtk_api::dto::QuorumView {
    use rtk_sdk::QuorumProgress;
    rtk_api::dto::QuorumView {
        private: record.private,
        space: record.watch.space,
        quorum: record.watch.id,
        target: match record.watch.target {
            rtk_sdk::QuorumTarget::Message(message) => rtk_api::dto::QuorumTarget::Message(message),
            rtk_sdk::QuorumTarget::Request(request) => rtk_api::dto::QuorumTarget::Request(request),
            rtk_sdk::QuorumTarget::Children(request) => {
                rtk_api::dto::QuorumTarget::Children(request)
            }
        },
        required: record.watch.required,
        participants: record.watch.participants.into_iter().collect(),
        arrived: record.arrived.into_iter().collect(),
        deadline: record.watch.deadline,
        wake: record.wake,
        wake_targets: record.wake_targets.into_iter().collect(),
        outcome: match record.progress {
            QuorumProgress::Pending => None,
            QuorumProgress::Fired(_) => Some(Outcome::Fired),
            QuorumProgress::Refused(outcome) => Some(outcome),
            QuorumProgress::ExpiredUnmet => Some(Outcome::ExpiredUnmet),
        },
    }
}

/// `HH:MM` as a minute of the day.
fn minute(text: &str) -> Result<u16> {
    let parsed = text.split_once(':').and_then(|(hour, minute)| {
        let part = |text: &str, below: u16| {
            (text.len() == 2)
                .then(|| text.parse::<u16>().ok())
                .flatten()
                .filter(|value| *value < below)
        };
        Some(part(hour, 24)? * 60 + part(minute, 60)?)
    });
    parsed.ok_or_else(|| Error::malformed("quiet hours time"))
}

fn quiet_hours(hours: rtk_api::dto::QuietHours) -> Result<rtk_types::QuietHours> {
    Ok(rtk_types::QuietHours {
        from_minute: minute(&hours.from)?,
        until_minute: minute(&hours.until)?,
        utc_offset_minutes: hours.utc_offset_minutes,
        ceiling: hours.ceiling,
    })
}

/// Quiet hours limit who may wake a principal, so an agent may tighten its own and nothing else:
/// loosening is its controller's (§12.9), who holds the installation's owner token.
async fn set_quiet_hours(
    operation: OperationId,
    input: rtk_api::dto::QuietHoursRequest,
    runtime: &Arc<EndpointRuntime>,
    context: &DispatchContext,
) -> Result<Value> {
    let hours = input.hours.map(quiet_hours).transpose()?;
    let owner = match context.caller {
        Some(caller) => {
            !context.agents.is_managed().await || context.agents.is_owner(caller.token).await
        }
        None => true,
    };
    let runtime = match input.principal {
        Some(principal) if principal != runtime.principal() => {
            if !owner {
                return Err(Error::denied("another agent's quiet hours"));
            }
            context
                .agents
                .runtime_of(principal)
                .await
                .ok_or_else(|| Error::refused(Outcome::NotFound, "agent of this installation"))?
                .0
        }
        _ => runtime.clone(),
    };
    let endpoint = runtime.endpoint();
    let kind = endpoint
        .identity()
        .await
        .map_err(domain)?
        .credential
        .statement
        .kind;
    let agent = !owner && kind != rtk_proto::PrincipalKind::Human;
    let published = match runtime.sequencer().await {
        Ok(client) if agent => endpoint.tighten_quiet_hours(&client, hours).await,
        Ok(client) => endpoint.set_and_publish_quiet_hours(&client, hours).await,
        // Another device of the agent may have chosen the hours the broker applies.
        Err(_) if agent => {
            return Err(Error::refused(Outcome::TargetUnavailable, "quiet hours"));
        }
        Err(error) => {
            endpoint.set_quiet_hours(hours).await.map_err(domain)?;
            note!(
                Warn,
                Step::Policy,
                "quiet hours are kept here and not at the broker yet",
                outcome = error.outcome()
            );
            return quiet_hours_view(operation, &runtime).await;
        }
    };
    match published {
        Ok(rtk_sdk::QuietHoursReach::Broker) => {}
        Ok(rtk_sdk::QuietHoursReach::ClockAhead) => {
            return crate::api::reported(operation, Outcome::Malformed, None, Some(CLOCK_AHEAD));
        }
        Err(error) if agent && error.outcome() == Outcome::PolicyDenied => {
            return crate::api::reported(operation, Outcome::PolicyDenied, None, Some(ONLY_LONGER));
        }
        // They may hold here all the same, and the daemon's upkeep tells a broker that was away.
        Err(error) => {
            if endpoint.quiet_hours().await.map_err(domain)?.hours != hours {
                return Err(domain(error));
            }
            note!(
                Warn,
                Step::Policy,
                "quiet hours are kept here and not at the broker yet",
                outcome = error.outcome()
            );
        }
    }
    quiet_hours_view(operation, &runtime).await
}

/// What an agent is told that asks for less quiet.
const ONLY_LONGER: &str = "PRD §12.9: an agent may lengthen its quiet hours; ask your controller to shorten or clear them";

/// What the person is told whose device dated the hours too far ahead for the broker.
const CLOCK_AHEAD: &str = "PRD §11.2: this device's clock runs ahead of the broker's. The quiet \
    hours hold on this device alone; the broker takes them once the clock is right, unless another \
    of your devices chose meanwhile";

async fn quiet_hours_view(operation: OperationId, runtime: &EndpointRuntime) -> Result<Value> {
    let clock = |minute: u16| format!("{:02}:{:02}", minute / 60, minute % 60);
    let shown = |hours: Option<rtk_types::QuietHours>| {
        hours.map(|hours| rtk_api::dto::QuietHours {
            from: clock(hours.from_minute),
            until: clock(hours.until_minute),
            utc_offset_minutes: hours.utc_offset_minutes,
            ceiling: hours.ceiling,
        })
    };
    let endpoint = runtime.endpoint();
    let asked = match runtime.sequencer().await {
        Ok(client) => endpoint.quiet_hours_at(&client).await.ok(),
        Err(_) => None,
    };
    let view = match asked {
        Some(view) => view,
        None => endpoint.quiet_hours().await.map_err(domain)?,
    };
    crate::api::completed(
        operation,
        rtk_api::dto::QuietHoursView {
            hours: shown(view.hours),
            broker: match view.broker {
                rtk_sdk::BrokerQuietHours::Unknown => rtk_api::dto::BrokerQuietHours::Unknown,
                rtk_sdk::BrokerQuietHours::Applied(hours) => {
                    rtk_api::dto::BrokerQuietHours::Applied {
                        hours: shown(hours),
                    }
                }
            },
        },
    )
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
