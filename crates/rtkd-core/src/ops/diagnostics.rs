//! Authenticated explain traces and read-only preflight assembly (PRD §21.1, §21.5).
use super::*;

use rtk_proto::Payload;
use rtk_sdk::{HistoryStatus, VisibleMessage};

pub(super) async fn dispatch(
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
            // Use the active selection. A newly staged catalog has no
            // bearing on the host of an already running instance.
            let mut engines = Vec::new();
            if let Some(endpoint) = &context.endpoint
                && let Ok(service) = endpoint.extensions()
            {
                engines.push(("extension.endpoint", service.runtime()));
            }
            if context.embedded_broker {
                engines.push(("extension.broker", crate::extension::BROKER_RUNTIME));
            }
            let evidence = context
                .config
                .evidence_for(&context.state_dir, engines)
                .await?;
            crate::api::completed(operation, evidence)
        }
        (OperationId::Explain, Request::Explain(input)) => explain(operation, input, &context)
            .await
            .map_err(|error| match error.outcome() {
                Outcome::NotVisible | Outcome::NotFound => {
                    Error::refused(Outcome::NotFound, "explain target")
                }
                _ => error,
            }),
        (OperationId::Preflight, Request::Preflight(input)) => {
            preflight(operation, input, &context).await
        }
        (OperationId::Rehearse, Request::Rehearse(input)) => {
            super::rehearse::run(input, &context.state_dir).await
        }
        (OperationId::StateList, Request::StateList(input)) => {
            let offset = super::thread::offset(&input)?;
            let (rows, more) = context
                .endpoint()?
                .endpoint()
                .followed_register_slice(input.space, offset, input.limit as usize)
                .await
                .map_err(domain)?;
            let next_cursor = (more > 0).then(|| offset.saturating_add(rows.len()).to_string());
            let items = rows
                .into_iter()
                .map(|row| rtk_api::dto::FollowedRegisterRef {
                    space: row.space,
                    register: row.register,
                })
                .collect();
            crate::api::completed(operation, rtk_api::dto::Page { items, next_cursor })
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
            let value = rtk_sdk::encode_json(&input.write.value).map_err(domain)?;
            let id = endpoint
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
            crate::api::done_but(
                operation,
                rtk_api::dto::StateWriteReceipt {
                    space: input.space,
                    entry: rtk_api::dto::OutboxId(id.0),
                },
                "Pass reply.result to rtk state result --args on this endpoint. Poll while durably-queued.",
            )
        }
        (OperationId::StateResult, Request::StateResult(receipt)) => {
            let (generation, seq) = context
                .endpoint()?
                .endpoint()
                .register_write_result(receipt.space, rtk_sdk::OutboxId(receipt.entry.0))
                .await
                .map_err(domain)?;
            crate::api::completed(operation, rtk_api::dto::Committed { generation, seq })
        }
        (OperationId::StateWriters, Request::StateWriters(input)) => {
            let endpoint = context.endpoint()?;
            let table: std::collections::BTreeMap<_, _> = endpoint
                .endpoint()
                .register_writers(input.space)
                .await
                .map_err(domain)?
                .into_iter()
                .map(|(register, writers)| {
                    (
                        register,
                        rtk_api::dto::RegisterWriters {
                            roles: writers.roles.into_iter().collect(),
                            principals: writers.principals.into_iter().collect(),
                        },
                    )
                })
                .collect();
            crate::api::completed(operation, table)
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

/// Scope the observation to this read. An absent or unreachable custodian gives no evidence.
pub(super) async fn diagnostic_endpoint(
    context: &DispatchContext,
    endpoint: &rtk_sdk::Endpoint,
    space: Option<rtk_types::SpaceId>,
) -> rtk_sdk::Endpoint {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let mut observed = rtk_sdk::CustodyObservations::default();
    if let Some(peer) = &context.custodian {
        if let Ok(GateAnswer::VQuorum(holds)) = peer.gate(GateCall::VQuorum).await {
            observed.v_quorum = Some(holds);
        }
        if let Some(runtime) = &context.endpoint {
            let principal = runtime.principal();
            if let Ok(GateAnswer::Assurance(facts)) =
                peer.gate(GateCall::Assurance { principal, space }).await
            {
                observed.facts = facts;
            }
        }
    }
    endpoint.with_custody(observed)
}

async fn preflight(
    operation: OperationId,
    input: rtk_api::dto::PreflightRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let mut others = Vec::new();
    if let rtk_api::dto::PreflightAction::Notify(notify) = &input.action {
        if super::notify::notify_platform(notify.platform).is_none() {
            return crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some("notify platform milestone absent (PRD §25 E3)"),
            );
        }
        super::notify::validate_destinations(notify)?;
        others.extend(notify.destinations.iter().skip(1).map(|d| d.space));
    }
    if !input.cached_only
        && let Some(space) = preflight_space(&input.action)
    {
        let runtime = context.endpoint()?;
        // Each space can have a different sequencer. Keep a single deadline
        // for reaching all of them, and evaluate under the primary's fresh
        // snapshot only if every other read also completed (§17.6).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let refresh = async {
            for destination in others {
                let client = runtime.sequencer_for(destination).await?;
                client
                    .preview_current(
                        destination,
                        deadline.saturating_duration_since(tokio::time::Instant::now()),
                        std::future::ready(()),
                    )
                    .await
                    .map_err(domain)?;
            }
            runtime.sequencer_for(space).await
        };
        match tokio::time::timeout_at(deadline, refresh).await {
            Ok(Ok(client)) => match client
                .preview_current(
                    space,
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                    evaluate_preflight(operation, input.clone(), context),
                )
                .await
                .map_err(domain)
            {
                Ok(answer) => return answer,
                Err(error) if offline(&error) => {}
                Err(error) => return Err(error),
            },
            Ok(Err(error)) if !offline(&error) => return Err(error),
            _ => {}
        }
    }
    evaluate_preflight(operation, input, context).await
}

async fn evaluate_preflight(
    operation: OperationId,
    input: rtk_api::dto::PreflightRequest,
    context: &DispatchContext,
) -> Result<Value> {
    let space = preflight_space(&input.action);
    let prediction = if matches!(input.action, rtk_api::dto::PreflightAction::Send(_)) {
        preflight_endpoint(operation, input, context).await
    } else {
        preflight_other(operation, input, context).await
    };
    // Idempotent retries and early admission refusals have no new delivery to evaluate.
    // Never reopen an upload or return space metadata to someone without read authority.
    let (Some(space), Err(error)) = (space, &prediction) else {
        return prediction;
    };
    if !matches!(
        error.outcome(),
        Outcome::Unknown
            | Outcome::PolicyDenied
            | Outcome::CasConflict
            | Outcome::CapabilityAbsent
            | Outcome::CapabilityWithdrawn { .. }
            | Outcome::TimedOut
            | Outcome::UnsupportedForRecipient
            | Outcome::DeclinedByRecipientPolicy
    ) {
        return prediction;
    }
    let endpoint = context.endpoint()?;
    let Ok((snapshot, label)) = endpoint.endpoint().preflight_space_snapshot(space).await else {
        return prediction;
    };
    let mut result = local_preview(label, snapshot);
    result.unknown.push("no new delivery evaluated".into());
    reported_preview(
        operation,
        error.outcome(),
        result,
        error.reason().unwrap_or("action refused"),
    )
}

/// Endpoint-owned preflight used by the daemon's local API driver.
async fn preflight_endpoint(
    operation: OperationId,
    input: rtk_api::dto::PreflightRequest,
    context: &DispatchContext,
) -> Result<Value> {
    if operation != OperationId::Preflight {
        return Err(Error::malformed("preflight operation"));
    }

    let rtk_api::dto::PreflightAction::Send(send) = input.action else {
        return unavailable(operation, "preflight action mismatch");
    };
    let runtime = context.endpoint()?;
    let replay = || {
        Err(Error::refused(
            Outcome::Unknown,
            "this retry reuses an existing submission. There is no new delivery to predict",
        ))
    };
    let idempotency_key = send.idempotency_key;
    let super::message::Submission::New(draft) =
        super::message::draft(context, &runtime, send, true).await?
    else {
        return replay();
    };
    let copying = !draft.copies.is_empty();
    let Some((preview, evaluated)) = diagnostic_endpoint(context, runtime.endpoint(), None)
        .await
        .preview_submission(
            draft.compose,
            draft.copies,
            super::message::MAX_ATTACHMENT_BYTES,
            draft.deadlines,
            idempotency_key,
            draft.intent,
        )
        .await
        .map_err(domain)?
    else {
        return replay();
    };
    let mut result = evaluated_preflight(&evaluated.report, &evaluated.quiet)?;
    if draft.has_attachments {
        result.unknown.push("attachment transfer".into());
    }
    if copying {
        result
            .unknown
            .push("stored attachment remote view authorization".into());
    }
    result.ceremony_required |= preview.ceremony_required;
    result.burn_conflicts = preview.burn_conflicts;
    result.destinations.extend(preview.destinations);
    result.destinations.sort();
    result.destinations.dedup();
    result.andons = super::governance::andon_views(evaluated.andons);
    crate::api::completed(operation, result)
}

fn credentials(control: rtk_delivery::CredentialControl) -> &'static str {
    match control {
        rtk_delivery::CredentialControl::Controlled => "controlled",
        rtk_delivery::CredentialControl::Uncontrolled => "uncontrolled",
    }
}

fn assurance(advisory: bool) -> &'static str {
    if advisory {
        "advisory, no bound"
    } else {
        "enforced-conditional on correct prices and provider output limits"
    }
}

async fn explain(
    operation: OperationId,
    input: rtk_api::dto::ExplainRequest,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    let target = input.target.clone();
    if let rtk_api::dto::ExplainTarget::Request(request) = &target {
        let snapshot = endpoint
            .request_trace_snapshot(*request)
            .await
            .map_err(domain)?;
        if snapshot.message.is_none() {
            let item = rtk_explain::explain::Item::Request(rtk_explain::explain::RequestReport {
                id: *request,
                state: snapshot.state,
                final_outcome: snapshot.outcome,
                possible_duplicates: 0,
                reconciliations: Vec::new(),
            });
            let report = assemble_metadata(endpoint, &item)?;
            let mut result = metadata_result(target.clone());
            result.detail = Some(serde_json::json!(report.detail()));
            result
                .unknown
                .push("sequencer acknowledgment and execution history".into());
            if input.diagram {
                result.mermaid = Some(rtk_explain::diagram::mermaid(&report).map_err(domain)?);
            }
            return crate::api::completed(operation, result);
        }
    }
    let mut value = match &target {
        rtk_api::dto::ExplainTarget::Budget(id) => {
            let ledger = id.decode().map_err(|_| Error::malformed("budget ledger"))?;
            let (control, view) = endpoint.monetary_diagnostic(ledger).await.map_err(domain)?;
            let mut result = metadata_result(target.clone());
            result.detail = Some(serde_json::json!({
                "credentials": credentials(control),
                "assurance": assurance(view.advisory),
                "self_reported_unverified": view.self_reported_unverified.to_string(),
                "reserved": view.reserved,
                "settled": view.settled,
                "disputed": view.disputed,
                "headroom": view.headroom,
                "finite_overshoot_bound": view.finite_overshoot_bound,
            }));
            crate::api::completed(operation, result)?
        }
        rtk_api::dto::ExplainTarget::Key(id) => {
            match external_key_metadata(operation, *id, input.diagram, context).await? {
                Some(value) => value,
                None => explain_endpoint(operation, input.clone(), endpoint, &runtime).await?,
            }
        }

        rtk_api::dto::ExplainTarget::Bridge(id) => {
            let (view, revoked) = super::bridge::diagnostic(context, *id).await?;
            let mut result = metadata_result(input.target.clone());
            #[cfg(feature = "notify")]
            let posts = mirror_history(endpoint, &view).await?;
            #[cfg(not(feature = "notify"))]
            let posts: Vec<(rtk_types::MessageRef, rtk_types::Timestamp, bool)> = Vec::new();
            // Counted where the bridge runs, and unknown everywhere else.
            #[cfg(feature = "notify")]
            let duplicates = possible_duplicates(context, *id).await?;
            #[cfg(not(feature = "notify"))]
            let duplicates: Option<u64> = None;
            let assurance = super::bridge::assurance(
                endpoint,
                view.space,
                view.mode,
                view.platform,
                &view.operator,
                &view.infrastructure,
            )
            .await;
            result.detail = Some(serde_json::json!({
                "assurance": assurance,
                "posts": posts.iter().map(|(message, at, placeholder)| serde_json::json!({
                    "message": message, "reported_at": at, "placeholder": placeholder,
                })).collect::<Vec<_>>(),
                "possible_duplicates": duplicates,
                "bridge": view,
                "plaintext_recipient": format!(
                    "{} (operated by {}): {}",
                    view.principal,
                    if view.operator.is_empty() { "an undeclared operator, counted as host-operated" } else { view.operator.as_str() },
                    assurance.statement,
                ),
                "removed": revoked,
                "opt_in": "attaching approves the bridge; each author opts in separately",
            }));
            result
                .unknown
                .extend(["delivery history".into(), "notice history".into()]);
            result.registration = Some(rtk_api::dto::RegistrationTrace {
                level: None,
                kind: Some(rtk_api::dto::RegistrationKind::Bridge),
                mode: Some(rtk_api::dto::RegistrationMode::Bridge(view.mode)),
                declaration: format!(
                    "the bridge member {} is a declared plaintext recipient; {}",
                    view.principal, assurance.statement
                ),
                deliveries: posts.iter().map(|(_, at, _)| delivered(*at)).collect(),
                notices: posts
                    .iter()
                    .filter(|(_, _, placeholder)| *placeholder)
                    .map(|(_, at, _)| delivered(*at))
                    .collect(),
                redemptions: 0,
                fetches: 0,
                coarse_ip_classes: vec![],
                revoked,
            });
            let item = rtk_explain::explain::Item::Bridge(rtk_explain::explain::BridgeReport {
                id: *id,
                mode: view.mode,
                registration: registration_report(revoked),
            });
            if input.diagram {
                result.mermaid = Some(
                    rtk_explain::diagram::mermaid(&assemble_metadata(endpoint, &item)?)
                        .map_err(domain)?,
                );
            }
            crate::api::completed(operation, result)?
        }
        rtk_api::dto::ExplainTarget::Revocation(id) => {
            let (head, record) = committed_revocation(&runtime, (*id).into()).await?;
            let revocation_target = record.target.clone();
            let observed =
                super::security::revocation_observations(context, &runtime, &record).await?;
            let until = observed.answer.stops_at;
            use rtk_explain::explain::{Cutoff, Escaped, ExpiringCutoff, RevocationReport};
            let mut report = RevocationReport::new(record).map_err(domain)?;
            report
                .rotate_at_source
                .extend(&observed.answer.rotate_at_source);
            for entry in &observed.epochs {
                for &epoch in &entry.epochs {
                    report.already_escaped.push(Escaped::Epochs {
                        space: entry.space,
                        first: epoch,
                        last: epoch,
                    });
                }
            }
            report
                .already_escaped
                .extend(observed.held.iter().copied().map(Escaped::CustodianHeld));
            report.already_escaped.extend(
                observed
                    .contained
                    .iter()
                    .copied()
                    .map(Escaped::ContainedUse),
            );
            report.already_escaped.extend(
                observed
                    .disclosures
                    .iter()
                    .copied()
                    .map(Escaped::Disclosure),
            );
            if let rtk_proto::RevocationTarget::Device { device, .. } = revocation_target {
                report.stopped.extend([
                    Cutoff::Sessions(device),
                    Cutoff::Claims(device),
                    Cutoff::Custodian(device),
                ]);
                report
                    .stops_at
                    .extend(observed.deadlines.iter().map(|(_, at)| ExpiringCutoff {
                        scope: Cutoff::Tokens(device),
                        at: *at,
                    }));
            }
            let suspect_range_actions = observed.suspect_range_actions;
            report.suspect_actions = observed.suspect;
            let item = rtk_explain::explain::Item::Revocation(report);
            let report = assemble_metadata(endpoint, &item)?;
            let mut result = metadata_result(input.target.clone());
            result.detail = Some(
                serde_json::to_value(report.detail())
                    .map_err(|_| Error::malformed("revocation detail"))?,
            );
            result.generation = Some(head.generation);
            result.authority = vec![
                rtk_api::dto::Rce::new(&head)
                    .map_err(|_| Error::malformed("revocation position"))?,
            ];
            result.unknown = observed.unknown;
            let mut advice = observed.answer.already_escaped;
            advice.extend(
                observed
                    .answer
                    .rotate_at_source
                    .iter()
                    .map(|id| format!("Rotate {id} at its source.")),
            );
            let mut stops_at_expiry: Vec<_> = observed
                .deadlines
                .into_iter()
                .map(|(space, at)| format!("grant in {space} expires at {}", at.rfc3339()))
                .collect();
            if until.is_some() {
                stops_at_expiry
                    .push("high-risk capability tokens within one hour of revocation".into());
                stops_at_expiry.push(
                    "all other outstanding capability tokens within 24 hours of revocation".into(),
                );
                advice.push("The token deadline is an upper bound. Local disclosures cannot establish erasure.".into());
            }
            result.revocation = Some(rtk_api::dto::RevocationTrace {
                stopped_immediately: observed
                    .answer
                    .stopped_now
                    .into_iter()
                    .map(|name| name.strip_prefix("its ").unwrap_or(&name).to_owned())
                    .collect(),
                outstanding_tokens_until: until,
                stops_at_expiry,
                suspect_range_actions,
                readable_epochs: observed.epochs,
                custodian_held_secrets: observed.held.into_iter().collect(),
                contained_use_secrets: observed.contained.into_iter().collect(),
                disclosures: observed.disclosures.into_iter().map(Into::into).collect(),
                advice,
            });
            if input.diagram {
                result.mermaid = Some(rtk_explain::diagram::mermaid(&report).map_err(domain)?);
            }
            if result.unknown.is_empty() {
                crate::api::completed(operation, result)?
            } else {
                partial_trace(operation, result, "revocation")?
            }
        }
        rtk_api::dto::ExplainTarget::Notify(id) => {
            let (view, revoked) = super::notify::diagnostic(context, *id).await?;
            let mut result = metadata_result(input.target.clone());
            let (delivery, times) = super::notify::delivery(context, &view).await;
            let notices: Vec<_> = times.into_iter().map(delivered).collect();
            result.detail =
                Some(serde_json::json!({"notify": view, "revoked": revoked, "delivery": delivery}));
            result
                .unknown
                .extend(["delivery history".into(), "notice history".into()]);
            result.registration = Some(rtk_api::dto::RegistrationTrace {
                level: None,
                kind: Some(rtk_api::dto::RegistrationKind::Notify),
                mode: Some(rtk_api::dto::RegistrationMode::Notify(view.cadence)),
                declaration: "recipient-owned fixed schema activity notices".into(),
                deliveries: notices.clone(),
                notices,
                redemptions: 0,
                fetches: 0,
                coarse_ip_classes: vec![],
                revoked,
            });
            let item = rtk_explain::explain::Item::Notify(rtk_explain::explain::NotifyReport {
                id: *id,
                registration: registration_report(revoked),
            });
            if input.diagram {
                result.mermaid = Some(
                    rtk_explain::diagram::mermaid(&assemble_metadata(endpoint, &item)?)
                        .map_err(domain)?,
                );
            }
            crate::api::completed(operation, result)?
        }
        rtk_api::dto::ExplainTarget::Secret(id)
        | rtk_api::dto::ExplainTarget::SecretLedger { handle: id, .. } => 'secret: {
            let after = match &input.target {
                rtk_api::dto::ExplainTarget::SecretLedger { after, .. } => *after,
                _ => 0,
            };
            let mut result = metadata_result(input.target.clone());
            let revocation = published_end(&runtime, *id).await;
            let Some(mut panel) = held_page(context, *id, after).await? else {
                let mut classes = None;
                let gift = match crate::secret_state::load(&context.state_dir, *id) {
                    Ok(record) if record.payload.is_some() => {
                        classes = Some(
                            record
                                .policy
                                .uses
                                .iter()
                                .map(|u| u.class)
                                .collect::<Vec<_>>(),
                        );
                        Some(record.gift()?)
                    }
                    Err(error) if error.outcome() != Outcome::NotFound => return Err(error),
                    _ => endpoint
                        .secret_given(*id)
                        .await
                        .map_err(domain)?
                        .map(|entry| entry.gift),
                }
                .filter(|gift| gift.creator == runtime.principal());
                let Some(gift) = gift else {
                    // Revoking a pending import discards it. The creator can still
                    // follow the committed end from the handle to its journal ID.
                    let id = revocation
                        .ok_or_else(|| Error::refused(Outcome::NotFound, "secret metadata"))?;
                    result.detail = Some(serde_json::json!({"revocation": id}));
                    result.unknown.push("custodian metadata".into());
                    return partial_trace(operation, result, "secret");
                };
                result.unknown.push(
                    "No local use ledger. Ask the recipients about uses and disclosures.".into(),
                );
                let mut detail = serde_json::json!({
                    "handle": id, "generation": gift.generation,
                    "expires": gift.expires,
                    "recovery": super::secret::recovery_labels(context, gift).await?,
                    "end": crate::secret_ends::note(context, &runtime, *id).await?.map(|note| note.text),
                    "advice": super::secret::END_ADVICE,
                    // Without the ledger the limits are the same ones.
                    "limits": rtk_labels::catalog::secret_disclosures(classes.as_deref()),
                });
                if let Some(id) = revocation {
                    detail["revocation"] = serde_json::json!(id);
                }
                result.detail = Some(detail);
                break 'secret crate::api::completed(operation, result)?;
            };
            if panel.policy.creator == runtime.principal() && panel.advice.is_empty() {
                panel.advice.push(super::secret::END_ADVICE.into());
            }
            let classes: Vec<_> = panel.handle.uses().iter().map(|u| u.class).collect();
            let limits = rtk_labels::catalog::secret_disclosures(Some(&classes));
            result.secret = Some(rtk_api::dto::SecretTrace {
                handle: rtk_api::dto::Rce::new(&panel.handle)
                    .map_err(|_| Error::malformed("secret handle"))?,
                mode: match panel.mode {
                    rtk_secrets::custody::CarryMode::S1 => rtk_api::dto::SecretMode::Carry,
                    rtk_secrets::custody::CarryMode::S2Bound => rtk_api::dto::SecretMode::Bound,
                    rtk_secrets::custody::CarryMode::S2Contained => {
                        rtk_api::dto::SecretMode::Contained
                    }
                    rtk_secrets::custody::CarryMode::S3 => rtk_api::dto::SecretMode::Readable,
                },
                budget_mode: match panel.policy.budget.mode {
                    rtk_secrets::budget::BudgetMode::None => rtk_api::dto::SecretBudgetMode::None,
                    rtk_secrets::budget::BudgetMode::Partitioned => {
                        rtk_api::dto::SecretBudgetMode::Partitioned
                    }
                    rtk_secrets::budget::BudgetMode::Sequenced => {
                        rtk_api::dto::SecretBudgetMode::Sequenced
                    }
                },
                // Without a budget nothing is charged, and the uses performed are all there is.
                spending: match panel.policy.budget.mode {
                    rtk_secrets::budget::BudgetMode::None => panel.performed,
                    _ => panel.spent,
                },
                policy: format!(
                    "Owner-signed use policy. See detail for metadata and the signed use ledger.\n{limits}"
                ),
                uses: panel
                    .ledger
                    .iter()
                    .filter_map(|entry| {
                        entry
                            .statement
                            .use_class
                            .map(|use_class| rtk_api::dto::SecretUseTrace {
                                attempt: entry.statement.attempt,
                                use_class,
                                at: entry.statement.at,
                                outcome: entry.statement.outcome.clone(),
                            })
                    })
                    .collect(),
                relays: relayed(&panel)
                    .map(|(to, ..)| to)
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                creation_path: panel.creation,
                echo_records: panel
                    .ledger
                    .iter()
                    .filter(|entry| entry.statement.echo_detected)
                    .map(|entry| rtk_api::dto::SecretEchoTrace {
                        at: entry.statement.at,
                        attempt: entry.statement.attempt,
                    })
                    .collect(),
            });
            if panel.policy.creator == runtime.principal()
                && let Ok(record) = crate::secret_state::load(&context.state_dir, *id)
                && record.creator.principal == runtime.principal()
                && record.policy.generation > panel.policy.generation
                && record.payload.is_some()
            {
                panel.advice.push(format!("This ledger covers the earlier generation. Published generation {} awaits delivery here.", record.policy.generation.0));
                panel
                    .advice
                    .extend(super::secret::recovery_labels(context, record.gift()?).await?);
            }
            let item = secret_item(&panel, endpoint.now())?;
            let composed = assemble_metadata(endpoint, &item)?;
            let mut detail = serde_json::json!({"composed": composed.detail(), "observed": panel});
            if let Some(id) = revocation {
                detail["revocation"] = serde_json::json!(id);
            }
            result.detail = Some(detail);
            if input.diagram {
                result.mermaid = Some(rtk_explain::diagram::mermaid(&composed).map_err(domain)?);
            }
            crate::api::completed(operation, result)?
        }
        rtk_api::dto::ExplainTarget::Link(id) => {
            let (observed, declaration) = observed_link(&runtime, *id).await?;
            let mut result = metadata_result(input.target.clone());
            result.detail = Some(
                serde_json::json!({"link": declaration, "fetches": observed.fetches, "redemptions": observed.redemptions, "ip_classes": observed.ip_classes, "revoked": observed.revoked, "broker_receipts": observed.receipts}),
            );
            result.registration = Some(rtk_api::dto::RegistrationTrace {
                level: Some(declaration.level),
                kind: Some(rtk_api::dto::RegistrationKind::Link(declaration.verb)),
                mode: Some(rtk_api::dto::RegistrationMode::Link(declaration.mode)),
                // The shortener operator is named in the link's disclosure (§13.7).
                declaration: declaration.sharing_notice(),
                deliveries: vec![],
                notices: vec![],
                redemptions: observed.redemptions,
                fetches: observed.fetches,
                coarse_ip_classes: observed
                    .ip_classes
                    .iter()
                    .map(|(class, _)| class.clone())
                    .collect(),
                revoked: observed.revoked,
            });
            let item = rtk_explain::explain::Item::Link(rtk_explain::explain::LinkReport {
                id: *id,
                level: declaration.level,
                verb: declaration.verb,
                retrieval: declaration.mode,
                registration: registration_report(observed.revoked),
                fetches: observed
                    .ip_classes
                    .iter()
                    .map(|(class, count)| {
                        use rtk_explain::explain::CoarseIpClass;
                        let class = match class.as_str() {
                            "public" => CoarseIpClass::Public,
                            "private" => CoarseIpClass::Private,
                            "oblivious" => CoarseIpClass::Oblivious,
                            _ => CoarseIpClass::Unknown,
                        };
                        (class, *count)
                    })
                    .collect(),
            });
            if input.diagram {
                result.mermaid = Some(
                    rtk_explain::diagram::mermaid(&assemble_metadata(endpoint, &item)?)
                        .map_err(domain)?,
                );
            }
            crate::api::completed(operation, result)?
        }
        rtk_api::dto::ExplainTarget::Webhook(id) => {
            let super::webhook::Observed {
                mut deliveries,
                downgrade,
                message,
                view,
                origin,
                expires,
                revoked,
                ..
            } = super::webhook::get(context, *id).await?;
            let kind = view.kind;
            let mut stance = view.stance;
            if let rtk_api::dto::WebhookStance::E2 {
                outcome_lookup_url, ..
            } = &mut stance
            {
                *outcome_lookup_url = rtk_net::Destination::parse(outcome_lookup_url)
                    .map_err(domain)?
                    .origin()
                    .as_str()
                    .to_owned();
            }
            if let Some(receipt) = &view.last_ping_delivery {
                deliveries.push(delivered(
                    receipt.decode().map_err(domain)?.statement.observed_at(),
                ));
            }
            if kind == rtk_api::dto::WebhookKind::Ingest && view.callback_url.is_some() {
                deliveries.extend(
                    endpoint
                        .ingest_acceptances(*id, view.space)
                        .await
                        .map_err(domain)?
                        .into_iter()
                        .map(|at| rtk_api::dto::TraceStep {
                            stage: rtk_api::dto::TraceStage::Accepted,
                            at,
                            outcome: None,
                        }),
                );
            }
            let mut result = metadata_result(input.target.clone());
            result.detail = Some(
                serde_json::json!({"registration": id, "kind": kind, "possible_duplicates":view.possible_duplicates, "retention":(kind==rtk_api::dto::WebhookKind::Egress).then_some(rtk_webhooks::registration::LOSS_OF_CONTROL), "declared_at": message, "origin": origin, "expiry": expires, "revoked": revoked, "last_ping_possible_duplicates": view.last_ping_possible_duplicates, "undelivered": view.undelivered.iter().rev().take(128).map(|job| serde_json::json!({"state": job.state, "at": job.at})).collect::<Vec<_>>()}),
            );
            result
                .unknown
                .extend(["delivery history".into(), "notice history".into()]);
            result.registration = Some(rtk_api::dto::RegistrationTrace {
                level: None,
                kind: Some(rtk_api::dto::RegistrationKind::Webhook(kind.clone())),
                mode: Some(rtk_api::dto::RegistrationMode::Webhook(stance)),
                declaration: downgrade
                    .map_or_else(|| origin.clone(), |reason| format!("{origin} {reason}")),
                notices: if kind == rtk_api::dto::WebhookKind::Ping {
                    deliveries.clone()
                } else {
                    Vec::new()
                },
                deliveries,
                redemptions: 0,
                fetches: 0,
                coarse_ip_classes: vec![],
                revoked,
            });
            let item = rtk_explain::explain::Item::Webhook(rtk_explain::explain::WebhookReport {
                id: *id,
                kind: match kind {
                    rtk_api::dto::WebhookKind::Ping => rtk_explain::preflight::WebhookKind::Ping,
                    rtk_api::dto::WebhookKind::Egress => {
                        rtk_explain::preflight::WebhookKind::Egress
                    }
                    rtk_api::dto::WebhookKind::MemberDelivery => {
                        rtk_explain::preflight::WebhookKind::MemberDelivery
                    }
                    rtk_api::dto::WebhookKind::Ingest => {
                        rtk_explain::preflight::WebhookKind::Ingest
                    }
                },
                registration: registration_report(revoked),
            });
            if input.diagram {
                result.mermaid = Some(
                    rtk_explain::diagram::mermaid(&assemble_metadata(endpoint, &item)?)
                        .map_err(domain)?,
                );
            }
            crate::api::completed(operation, result)?
        }
        rtk_api::dto::ExplainTarget::Bound(rtk_types::Param::VQuorum) => {
            let observed = diagnostic_endpoint(context, endpoint, None).await;
            explain_endpoint(operation, input.clone(), &observed, &runtime).await?
        }
        _ => explain_endpoint(operation, input.clone(), endpoint, &runtime).await?,
    };
    if matches!(
        target,
        rtk_api::dto::ExplainTarget::Controller(_) | rtk_api::dto::ExplainTarget::Key(_)
    ) {
        let client = runtime.sequencer().await?;
        let entries =
            authority_pages(&client, rtk_proto::Scope::Principal(runtime.principal())).await?;
        let mut heads = Vec::new();
        let mut summaries = Vec::new();
        for (head, event) in &entries {
            let Some(rtk_proto::AuthorityEvent::Revocation {
                target: rtk_proto::RevocationTarget::ExternalBinding { principal, key },
                compromised_since,
                ..
            }) = event
            else {
                continue;
            };
            let relevant = match target {
                rtk_api::dto::ExplainTarget::Controller(owner) => {
                    *principal == owner && compromised_since.is_some()
                }
                rtk_api::dto::ExplainTarget::Key(id) => {
                    *principal == runtime.principal() && *key == id.into()
                }
                _ => false,
            };
            if relevant {
                heads.push(
                    rtk_api::dto::Rce::new(head)
                        .map_err(|_| Error::malformed("binding authority head"))?,
                );
                summaries.push(authority_summary(head, event.as_ref()));
                value["reply"]["result"]["generation"] = serde_json::json!(head.generation);
            }
        }
        if !heads.is_empty() {
            value["reply"]["result"]["authority"] = serde_json::json!(heads);
            value["reply"]["result"]["detail"]["authority_events"] = Value::Array(summaries);
        }
        if let rtk_api::dto::ExplainTarget::Controller(principal) = target {
            let ranges = entries
                .iter()
                .filter_map(|(_, event)| match event {
                    Some(rtk_proto::AuthorityEvent::Revocation {
                        target:
                            rtk_proto::RevocationTarget::ExternalBinding {
                                principal: owner,
                                key,
                            },
                        compromised_since: Some(start),
                        at,
                        ..
                    }) if *owner == principal => Some(rtk_api::dto::SuspectRange {
                        key: (*key).into(),
                        start: *start,
                        end: Some(*at),
                    }),
                    _ => None,
                })
                .collect::<Vec<_>>();
            value["reply"]["result"]["controller"]["suspect_ranges"] = serde_json::to_value(ranges)
                .map_err(|_| Error::malformed("controller suspect ranges"))?;
        }
        if matches!(target, rtk_api::dto::ExplainTarget::Key(_)) {
            let revoked = !heads.is_empty()
                || value["reply"]["result"]["key"]["revoked"]
                    .as_bool()
                    .unwrap_or(false);
            value["reply"]["result"]["key"]["revoked"] = Value::Bool(revoked);
            if revoked
                && let Some(properties) =
                    value["reply"]["result"]["detail"]["properties"].as_array_mut()
            {
                for property in properties {
                    if property["name"] == "role binding live at a fresh KT head" {
                        property["holds"] = Value::Bool(false);
                    }
                }
            }
        }
    }
    if input.diagram && value["reply"]["result"].is_object() {
        value["reply"]["result"]["mermaid"] = Value::Null;
        let diagram =
            rtk_explain::diagram::metadata_mermaid(&value["reply"]["result"]).map_err(domain)?;
        value["reply"]["result"]["mermaid"] = Value::String(diagram);
    }
    Ok(value)
}

/// Keep positions paired even when the broker withholds an event. Never
/// serialize a document, token, revocation target or other statement body.
fn authority_summary(
    head: &rtk_proto::JournalHead,
    event: Option<&rtk_proto::AuthorityEvent>,
) -> Value {
    let category = match event {
        Some(rtk_proto::AuthorityEvent::RegistrationDeclared { .. }) => "registration-declared",
        Some(event) => rtk_explain::explain::authority_category(event.category()),
        None => "withheld",
    };
    serde_json::json!({"position":head.position,"generation":head.generation,"category":category})
}

/// A device has no single space role. Only its owner can read the principal
/// journal heads. Peers retain verified notice positions without a generation.
async fn device_authority(
    runtime: &EndpointRuntime,
    device: &rtk_explain::explain::DeviceReport,
    result: &mut rtk_api::dto::ExplainResult,
) -> Result<()> {
    use rtk_proto::{AuthorityEvent, RevocationTarget};
    if device.principal != runtime.principal() {
        result
            .unknown
            .push("principal journal heads and generations".into());
        return Ok(());
    }
    let removal = runtime
        .endpoint()
        .removal_position(device.id)
        .await
        .map_err(domain)?;
    if let Some(position) = removal
        && let Some(detail) = &mut result.detail
    {
        detail["device"]["revocation_position"] = serde_json::json!(position);
    }
    let entries = async {
        let client = runtime.sequencer().await?;
        authority_pages(&client, rtk_proto::Scope::Principal(device.principal)).await
    }
    .await;
    let entries = match entries {
        Ok(entries) => entries,
        Err(error) if offline(&error) => {
            result
                .unknown
                .push("principal journal heads and generations".into());
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let mut events = Vec::new();
    for (head, event) in entries {
        let category = match &event {
            Some(AuthorityEvent::Revocation {
                target:
                    RevocationTarget::Device {
                        principal,
                        device: id,
                    },
                ..
            }) if *principal == device.principal && *id == device.id => "revocation",
            Some(AuthorityEvent::DeviceRemoval {
                principal,
                device: id,
            }) if *principal == device.principal && *id == device.id => "device-removal",
            Some(AuthorityEvent::CustodianKeyRevocation {
                principal,
                device: id,
                ..
            }) if *principal == device.principal && *id == device.id => "custodian-key-revocation",
            None => {
                let Some(observed) = device
                    .events
                    .iter()
                    .find(|event| event.position == head.position)
                else {
                    continue;
                };
                observed.category
            }
            _ => continue,
        };
        result.generation = Some(head.generation);
        result.authority.push(
            rtk_api::dto::Rce::new(&head).map_err(|_| Error::malformed("device authority head"))?,
        );
        events.push(serde_json::json!({"category":category,"position":head.position,"generation":head.generation}));
    }
    if result.authority.is_empty() {
        result
            .unknown
            .push("device journal position and generation".into());
    }
    if let Some(detail) = &mut result.detail {
        detail["authority_events"] = Value::Array(events);
    }
    Ok(())
}

fn offline(error: &Error) -> bool {
    matches!(
        error.outcome(),
        Outcome::TargetUnavailable | Outcome::JournalUnavailable | Outcome::TimedOut
    )
}

pub(super) fn delivered(at: rtk_types::Timestamp) -> rtk_api::dto::TraceStep {
    rtk_api::dto::TraceStep {
        stage: rtk_api::dto::TraceStage::Delivered,
        at,
        outcome: None,
    }
}

#[cfg(feature = "notify")]
async fn possible_duplicates(
    context: &DispatchContext,
    id: rtk_types::RegistrationId,
) -> Result<Option<u64>> {
    if !context.state_dir.join("bridge-role/bridge.db").is_file() {
        return Ok(None);
    }
    let store = crate::bridge_role::store(context)?;
    if !store.attachments().await.map_err(domain)?.contains(&id) {
        return Ok(None);
    }
    store
        .possible_duplicates(id)
        .await
        .map(Some)
        .map_err(domain)
}

/// Only the attached principal can attest to a post. Keep the newest 128 reports.
#[cfg(feature = "notify")]
async fn mirror_history(
    endpoint: &rtk_sdk::Endpoint,
    view: &rtk_api::dto::BridgeView,
) -> Result<Vec<(rtk_types::MessageRef, rtk_types::Timestamp, bool)>> {
    let mut posts = std::collections::VecDeque::new();
    let mut after = rtk_types::Seq(0);
    loop {
        let page = rtk_bridges::dialogue::read(endpoint, view.space, after, 128)
            .await
            .map_err(domain)?;
        let full = page.len() == 128;
        for (record, dialogue) in page {
            after = record.message.seq;
            if record.sender == view.principal
                && let Some(rtk_bridges::dialogue::Dialogue::Mirrored {
                    registration,
                    message,
                    placeholder,
                }) = dialogue
                && registration == view.registration
                && message.space == view.space
                && message.seq < after
            {
                if posts.len() == 128 {
                    posts.pop_front();
                }
                posts.push_back((message, record.delivered_at, placeholder));
            }
        }
        if !full {
            return Ok(posts.into());
        }
    }
}

fn registration_report(revoked: bool) -> rtk_explain::explain::RegistrationReport {
    rtk_explain::explain::RegistrationReport {
        state: if revoked {
            rtk_explain::explain::RegistrationState::Revoked
        } else {
            rtk_explain::explain::RegistrationState::Pending
        },
        declared_at: None,
        declaration: vec![],
        readers: vec![],
        deliveries: vec![],
        notices: vec![],
        redemptions: Default::default(),
        ledger: vec![],
        last_attempt: None,
        revoked_at: None,
        expiry: None,
    }
}
fn partial_trace(
    operation: OperationId,
    result: rtk_api::dto::ExplainResult,
    what: &str,
) -> Result<Value> {
    let reason = format!(
        "Partial {what} trace. Unknown: {}.",
        result.unknown.join(", ")
    );
    serde_json::to_value(rtk_api::dto::Response {
        operation,
        schema: operation.spec().schema_id(),
        reply: rtk_api::dto::Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            result: Some(result),
            proposal_id: None,
            retry_after: None,
            reason: Some(reason),
        },
    })
    .map_err(|_| Error::malformed("partial trace"))
}

/// A creator's locally recorded position identifies its own revocation, even
/// after a retry with a different request ID. Metadata stays readable offline.
async fn published_end(
    runtime: &EndpointRuntime,
    handle: rtk_types::SecretHandleId,
) -> Option<rtk_api::dto::RevocationId> {
    use crate::secret_state::{End, Published};
    let End {
        space,
        published: Some(Published::At(position)),
        ..
    } = crate::secret_state::load_end(runtime.state_directory(), handle).ok()??
    else {
        return None;
    };
    let page: rtk_broker::wire::AuthorityHeads = runtime
        .sequencer_for(space)
        .await
        .ok()?
        .request(
            &rtk_broker::wire::AuthorityHeadsRead {
                space,
                after: position.checked_sub(1)?,
            },
            std::time::Duration::from_secs(10),
        )
        .await
        .ok()?;
    page.events
        .into_iter()
        .find_map(|(head, event)| match event {
            rtk_proto::AuthorityEvent::Revocation {
                id,
                target:
                    rtk_proto::RevocationTarget::Secret {
                        space: origin,
                        handle: ended,
                    },
                ..
            } if head.scope == rtk_proto::Scope::Space(space)
                && head.position == position
                && origin == space
                && ended == handle =>
            {
                Some(id.into())
            }
            _ => None,
        })
}

/// A revocation the authority journal committed, for this principal or a space it is in.
pub(super) async fn committed_revocation(
    runtime: &EndpointRuntime,
    id: rtk_proto::RevocationId,
) -> Result<(rtk_proto::JournalHead, rtk_identity::RevocationRecord)> {
    let spaces = runtime.endpoint().spaces().await.map_err(domain)?;
    let scopes = std::iter::once(rtk_proto::Scope::Principal(runtime.principal()))
        .chain(spaces.into_iter().map(rtk_proto::Scope::Space));
    let mut unavailable = None;
    for scope in scopes {
        let page = async {
            let client = match scope {
                rtk_proto::Scope::Space(space) => runtime.sequencer_for(space).await?,
                _ => runtime.sequencer().await?,
            };
            authority_pages(&client, scope).await
        }
        .await;
        let entries = match page {
            Ok(entries) => entries,
            Err(error) if offline(&error) => {
                unavailable = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        for (head, event) in entries {
            if let Some(rtk_proto::AuthorityEvent::Revocation {
                id: held,
                target,
                compromised_since,
                at,
            }) = event
                && held == id
            {
                let record = rtk_identity::RevocationRecord {
                    id,
                    target,
                    sequenced_at: at,
                    compromised_since,
                    journal_position: Some(rtk_types::Seq(head.position)),
                };
                return Ok((head, record));
            }
        }
    }
    Err(unavailable.unwrap_or_else(|| Error::refused(Outcome::NotFound, "committed revocation")))
}
/// A link's declaration and what the broker observed of it, in whichever space holds it.
pub(super) async fn observed_link(
    runtime: &EndpointRuntime,
    link: rtk_types::LinkId,
) -> Result<(
    rtk_broker::wire::LinkDiagnostic,
    rtk_links::machine::Declaration,
)> {
    let endpoint = runtime.endpoint();
    let spaces = match endpoint.link_scope(link).await.map_err(domain)? {
        Some(space) => vec![space],
        None => endpoint.spaces().await.map_err(domain)?,
    };
    let mut unavailable = None;
    for space in spaces {
        let client = match runtime.sequencer_for(space).await {
            Ok(client) => client,
            Err(error) if offline(&error) => {
                unavailable = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        match client.link_observations(space, link).await {
            Ok(found) => {
                let declaration: rtk_links::machine::Declaration =
                    rtk_codec::from_slice(&found.declaration)
                        .map_err(|_| Error::malformed("link declaration"))?;
                if declaration.link != link {
                    return Err(Error::malformed("link diagnostic binding"));
                }
                return Ok((found, declaration));
            }
            Err(error) if matches!(error.outcome(), Outcome::NotFound | Outcome::NotVisible) => {}
            Err(error) => {
                let error = domain(error);
                if !offline(&error) {
                    return Err(error);
                }
                unavailable = Some(error);
            }
        }
    }
    Err(unavailable.unwrap_or_else(|| Error::refused(Outcome::NotFound, "link")))
}
pub(super) async fn secret_panel(
    context: &DispatchContext,
    handle: rtk_types::SecretHandleId,
) -> Result<rtk_custodian::lifecycle::Explanation> {
    secret_page(context, handle, 0).await
}

async fn secret_page(
    context: &DispatchContext,
    handle: rtk_types::SecretHandleId,
    after: u64,
) -> Result<rtk_custodian::lifecycle::Explanation> {
    held_page(context, handle, after)
        .await?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "secret metadata"))
}

async fn held_page(
    context: &DispatchContext,
    handle: rtk_types::SecretHandleId,
    after: u64,
) -> Result<Option<rtk_custodian::lifecycle::Explanation>> {
    let runtime = context.endpoint()?;
    let custodian = context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    match custodian
        .gate(rtk_custodian::protocol::GateCall::ExplainPage { handle, after })
        .await?
    {
        rtk_custodian::protocol::GateAnswer::Explained(panel)
            if panel.policy.creator == runtime.principal()
                || panel.held_for == runtime.principal() =>
        {
            Ok(Some(*panel))
        }
        rtk_custodian::protocol::GateAnswer::Explained(_) => {
            Err(Error::refused(Outcome::NotFound, "secret metadata access"))
        }
        rtk_custodian::protocol::GateAnswer::Refused(Outcome::NotFound) => Ok(None),
        rtk_custodian::protocol::GateAnswer::Refused(outcome) => {
            Err(Error::refused(outcome, "secret metadata"))
        }
        _ => Err(Error::malformed("custodian explanation")),
    }
}
/// Use the device's current declaration, never the observer's class (§14.8–9).
async fn enforcement_detail(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    device: Option<rtk_types::DeviceId>,
) -> Result<Value> {
    let class = if let Some(device) = device {
        endpoint
            .space_info(space)
            .await
            .map_err(domain)?
            .member_classes
            .into_iter()
            .find(|member| member.device == device)
            .and_then(|member| member.declared_enforcement)
    } else {
        None
    };
    let assurance = class.map_or("unknown, no bound", |class| {
        rtk_labels::authority_presentation(class).1
    });
    Ok(serde_json::json!({
        "device": device, "declared_enforcement": class,
        "constraints_and_budget": assurance,
        "taint_enforcement": assurance,
        "lineage": "Provenance alone provides no security guarantee."
    }))
}

/// Endpoint-owned explain used by the daemon's local API driver.
async fn explain_endpoint(
    operation: OperationId,
    input: rtk_api::dto::ExplainRequest,
    endpoint: &rtk_sdk::Endpoint,
    runtime: &EndpointRuntime,
) -> Result<Value> {
    if operation != OperationId::Explain {
        return Err(Error::malformed("explain operation"));
    }

    let metadata = match &input.target {
        rtk_api::dto::ExplainTarget::JoinRequest(id) => {
            Some(rtk_explain::explain::Target::JoinRequest(*id))
        }
        rtk_api::dto::ExplainTarget::Device(id) => Some(rtk_explain::explain::Target::Device(*id)),
        rtk_api::dto::ExplainTarget::Controller(id) => {
            Some(rtk_explain::explain::Target::Controller(*id))
        }
        rtk_api::dto::ExplainTarget::Key(id) => {
            Some(rtk_explain::explain::Target::Key((*id).into()))
        }
        rtk_api::dto::ExplainTarget::Consent(id) => {
            Some(rtk_explain::explain::Target::Consent(*id))
        }
        rtk_api::dto::ExplainTarget::Disclosure(id) => {
            Some(rtk_explain::explain::Target::Disclosure((*id).into()))
        }
        rtk_api::dto::ExplainTarget::Bound(parameter) => {
            Some(rtk_explain::explain::Target::Bound(Some(*parameter)))
        }
        _ => None,
    };
    if let Some(target) = metadata {
        let report = endpoint.explain_metadata(target).await.map_err(domain)?;
        let mut result = metadata_result(input.target.clone());
        result.detail = Some(
            serde_json::to_value(report.detail())
                .map_err(|_| Error::malformed("explain detail"))?,
        );
        // The signed removal identifies the same revocation on every device
        // of this principal, including one that only saw the broadcast.
        if let Some(rtk_explain::explain::Item::Device(device)) = report.detail()
            && device.revoked_at.is_some()
            && device.principal
                == endpoint
                    .identity()
                    .await
                    .map_err(domain)?
                    .credential
                    .statement
                    .principal_id
            && let Some(entry) = endpoint
                .identity_facts(device.principal)
                .await
                .map_err(domain)?
                .removals
                .iter()
                .find(|entry| entry.removal.statement.device == device.id)
            && let Some(detail) = result.detail.as_mut()
        {
            let id = endpoint
                .device_revocation_request(&entry.removal)
                .map_err(domain)?
                .id;
            detail["revocation"] = serde_json::json!(rtk_api::dto::RevocationId::from(id));
        }
        if let Some(rtk_explain::explain::Item::Bound(bound)) = report.detail() {
            result.bounds = unavailable_guarantees(&bound.guarantees)?;
        }
        if let Some(rtk_explain::explain::Item::Device(device)) = report.detail() {
            device_authority(runtime, device, &mut result).await?;
        }
        result.denials = report
            .trace()
            .denials
            .iter()
            .map(|denial| match denial {
                rtk_explain::explain::Denial::Outcome(outcome) => rtk_api::dto::DenialTrace {
                    retry_after: None,
                    outcome: outcome.clone(),
                    published_reason: None,
                    meaning: None,
                },
                rtk_explain::explain::Denial::Recipient {
                    outcome,
                    revealed_rule,
                } => rtk_api::dto::DenialTrace {
                    retry_after: None,
                    outcome: outcome.clone(),
                    published_reason: revealed_rule
                        .as_ref()
                        .map(|rule| format!("{} ({:?})", rule.subject, rule.action)),
                    meaning: None,
                },
            })
            .collect();
        if let rtk_api::dto::ExplainTarget::Controller(_) = input.target {
            result.controller = Some(rtk_api::dto::ControllerTrace {
                controller_set: rtk_api::dto::Rce::new(
                    &endpoint.controller_set().await.map_err(domain)?,
                )
                .map_err(|_| Error::malformed("controller set"))?,
                unread_consent: endpoint.unread_consent().await.map_err(domain)?,
                pending: endpoint
                    .pending_controller_changes()
                    .await
                    .map_err(domain)?,
                vetoes: crate::identity::controller_vetoes(endpoint).await?,
                suspect_ranges: crate::identity::suspect_ranges(endpoint).await?,
            });
        }
        if let rtk_api::dto::ExplainTarget::Key(id) = input.target {
            let set = endpoint.controller_set().await.map_err(domain)?;
            let key = set
                .keys()
                .iter()
                .find(|key| key.id().is_ok_and(|key| key == id.into()))
                .ok_or_else(|| Error::refused(Outcome::NotFound, "controller key"))?;
            result.key = Some(rtk_api::dto::KeyView {
                certification_statements: Vec::new(),
                forge_advisories: Vec::new(),
                signer_disclosure: None,
                fingerprint: None,
                key: id,
                material: rtk_api::dto::Rce::new(key)
                    .map_err(|_| Error::malformed("controller key"))?,
                bindings: endpoint
                    .controller_key_bindings(id.into())
                    .await
                    .map_err(domain)?
                    .iter()
                    .map(|binding| {
                        rtk_api::dto::Rce::new(binding).map_err(|_| Error::malformed("key binding"))
                    })
                    .collect::<Result<_>>()?,
                revoked: false,
                external_status_checked_at: None,
                external_status_warning: None,
                recovery_binding: None,
                attestations: Vec::new(),
            });
        }
        let external_key = result.key.as_ref().is_some_and(|key| {
            key.material
                .decode()
                .is_ok_and(|material| !matches!(material, rtk_proto::KeyMaterial::Ed25519(_)))
        });
        if input.diagram {
            result.mermaid = Some(rtk_explain::diagram::mermaid(&report).map_err(domain)?);
        }
        if external_key {
            return serde_json::to_value(rtk_api::dto::Response {
                operation,
                schema: operation.spec().schema_id(),
                reply: rtk_api::dto::Reply::Reported {
                    outcome: Outcome::TargetUnavailable,
                    result: Some(result),
                    proposal_id: None,
                    retry_after: None,
                    reason: Some("Partial external-key trace: retained controller bindings are shown; fresh KT role and external-status observations are unavailable (PRD §4.11).".into()),
                },
            }).map_err(|_| Error::malformed("key partial response"));
        }
        return crate::api::completed(operation, result);
    }
    let request_target = match &input.target {
        rtk_api::dto::ExplainTarget::Request(request) => Some(*request),
        _ => None,
    };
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
            resolution => {
                let space = match resolution {
                    rtk_sdk::LocatorResolution::Space(space)
                    | rtk_sdk::LocatorResolution::Thread { space, .. } => space,
                    _ => return Err(Error::refused(Outcome::NotVisible, "locator")),
                };
                let info = endpoint.space_info(space).await.map_err(domain)?;
                let item =
                    rtk_explain::explain::Item::Locator(rtk_explain::explain::LocatorReport {
                        id: rtk_explain::explain::LocatorId::from_bytes(rtk_crypto::sha256(
                            &rtk_codec::to_vec(
                                &locator.decode().map_err(|_| Error::malformed("locator"))?,
                            )
                            .map_err(|_| Error::malformed("locator"))?,
                        )),
                        target: None,
                        resolution: None,
                    });
                let report = assemble_metadata(endpoint, &item)?;
                let mut result = metadata_result(input.target.clone());
                result.detail = Some(
                    serde_json::json!({"locator": report.detail(), "resolution": {"space": space}}),
                );
                result.generation = Some(info.policy_generation);
                if input.diagram {
                    result.mermaid = Some(rtk_explain::diagram::mermaid(&report).map_err(domain)?);
                }
                return crate::api::completed(operation, result);
            }
        },
        _ => return Err(Error::refused(Outcome::NotFound, "explain target")),
    };
    let trace = endpoint.message_trace(message).await.map_err(domain)?;
    let lineage = match request_target {
        Some(request) => endpoint
            .request_diagnostic_lineage(message.space, request)
            .await
            .map_err(domain)?,
        None => Vec::new(),
    };
    let entry = &trace.entry;
    let mut denials = Vec::new();
    let published_reason = trace
        .refusal_rule
        .as_ref()
        .map(|rule| format!("{} ({:?}, {})", rule.subject, rule.action, rule.scope));
    match &entry.status {
        HistoryStatus::Validated | HistoryStatus::Own => {}
        HistoryStatus::Denied(outcome) => denials.push(rtk_api::dto::DenialTrace {
            retry_after: None,
            outcome: outcome.clone(),
            published_reason: None,
            meaning: if trace.private_refusal {
                Some("One of your rules refused this request. The owner can review the rules with `rtk consent ls`.".into())
            } else {
                published_reason.as_ref().map(|rule| format!("Refused by your rule for {rule}."))
            },
        }),
        HistoryStatus::Burned => denials.push(rtk_api::dto::DenialTrace {
            retry_after: None,
            outcome: Outcome::TargetBurned,
            published_reason: None,
            meaning: None,
        }),
        HistoryStatus::OfflineStale
        | HistoryStatus::Commit
        | HistoryStatus::HistoryOnly
        | HistoryStatus::NotAddressed
        | HistoryStatus::Withheld => {}
    }
    if entry.status == HistoryStatus::Own
        && let Some(delay) = endpoint
            .activation_overload(message)
            .await
            .map_err(domain)?
    {
        denials.push(rtk_api::dto::DenialTrace {
            outcome: Outcome::Overloaded,
            retry_after: Some(delay.retry_after),
            published_reason: None,
            meaning: Some("The server reports that a recipient had no free activation slot. The wake stayed queued. Check progress before sending more work.".into()),
        });
    }
    if entry.status == HistoryStatus::Own
        && let Some(outcome) = endpoint.denial(message).await.map_err(domain)?
    {
        let mut meaning = String::from(
            "The server reports a refusal of this message. A refusal carries no signature, so only the server answers for it. A receipt is signed by the device it names.",
        );
        meaning.push_str(match outcome {
            Outcome::EpochStale => " That device was let into the space again and may have missed that somebody restricted or withdrew what was asked before, so it does not begin. Cancel the request, because somebody else may still take it, and submit it again with a new key.",
            Outcome::OutcomeUnknown { .. } => " That device does not take the request up, for example because it was let into the space again, and whether anybody acted on it is not known. Do not submit it again: cancel it or wait for its deadline, and have a person confirm with `rtk reconcile` whether it was done.",
            _ => "",
        });
        denials.push(rtk_api::dto::DenialTrace {
            retry_after: None,
            outcome,
            published_reason,
            meaning: Some(meaning),
        });
    }
    let wake = matches!(input.target, rtk_api::dto::ExplainTarget::Wake(_));
    let client = match runtime.sequencer_for(message.space).await {
        Ok(client) => Some(client),
        Err(error) if offline(&error) => None,
        Err(error) => return Err(error),
    };
    let evidence = client.as_deref().filter(|_| !wake);
    let mut cached = !wake && evidence.is_none();
    let live = endpoint.diagnose_message(message, wake, request_target, evidence);
    let answer = if evidence.is_some() {
        tokio::time::timeout(std::time::Duration::from_secs(30), live)
            .await
            .map_err(|_| Error::refused(Outcome::TimedOut, "evidence journal"))
            .and_then(|answer| answer.map_err(domain))
    } else {
        live.await.map_err(domain)
    };
    let rtk_sdk::MessageExplanation {
        report: assembled,
        receipts,
        attempts: attempt_records,
        outcomes: outcome_records,
        evidence_gap,
    } = match answer {
        Ok(answer) => answer,
        Err(error)
            if evidence.is_some()
                && (offline(&error) || error.outcome() == Outcome::Overloaded) =>
        {
            cached = true;
            endpoint
                .diagnose_message(message, wake, request_target, None)
                .await
                .map_err(domain)?
        }
        Err(error) => return Err(error),
    };
    let mut device_receipts = Vec::new();
    for receipt in &receipts {
        // §9.2. The SDK verified the broker's deletion claim. Its tombstone is
        // in burns below, its expiry outcomes belong alongside other denials, and
        // the detail says that it leaves out the bytes of files.
        if matches!(receipt.issuer(), rtk_proto::Issuer::Broker(_))
            && receipt.kind() == rtk_proto::ReceiptKind::Burned
        {
            for (_, outcome) in receipt.expiry() {
                denials.push(rtk_api::dto::DenialTrace {
                    outcome: outcome.clone(),
                    published_reason: None,
                    retry_after: None,
                    meaning: Some("Reported by the broker at deletion.".into()),
                });
            }
            continue;
        }
        device_receipts.push(receipt_trace(receipt)?);
    }
    let lifecycle = assembled
        .trace()
        .lifecycle
        .iter()
        .map(|event| {
            use rtk_api::dto::TraceStage;
            use rtk_explain::explain::Stage;
            rtk_api::dto::TraceStep {
                stage: match event.stage {
                    Stage::Accepted => TraceStage::Accepted,
                    Stage::Sequenced => TraceStage::Sequenced,
                    Stage::Delivered => TraceStage::Delivered,
                    Stage::Validated => TraceStage::Validated,
                    Stage::Dispatched => TraceStage::Dispatched,
                    Stage::Injected => TraceStage::Injected,
                    Stage::Acknowledged => TraceStage::Acknowledged,
                },
                at: event.at,
                outcome: event.outcome.clone(),
            }
        })
        .collect();
    let mermaid = if input.diagram {
        Some(rtk_explain::diagram::mermaid(&assembled).map_err(domain)?)
    } else {
        None
    };
    let (stance, reserved) = if let Some(request) = request_target {
        endpoint
            .request_diagnostic_policy(message.space, request)
            .await
            .map_err(domain)?
    } else {
        (None, None)
    };
    if evidence_gap {
        denials.push(rtk_api::dto::DenialTrace {
            retry_after: None,
            outcome: Outcome::OutcomeUnknown {
                reason: Some(rtk_types::UnknownReason::EvidenceGap),
            },
            published_reason: None,
            meaning: None,
        });
    }
    let settled = if let Some(request) = request_target {
        endpoint
            .request_budget_settlement(message.space, request)
            .await
            .map_err(domain)?
    } else {
        None
    };
    let attempts = attempt_records
        .iter()
        .map(|record| {
            Ok(rtk_api::dto::AttemptTrace {
                record: rtk_api::dto::Rce::new(&record.statement)
                    .map_err(|_| Error::malformed("attempt record"))?,
                stance: (record.statement.effect_class == rtk_types::EffectClass::E3)
                    .then_some(stance.unwrap_or(rtk_types::E3Stance::AtMostOnce)),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let outcomes = outcome_records
        .iter()
        .map(|record| {
            rtk_api::dto::Rce::new(&record.statement)
                .map_err(|_| Error::malformed("outcome record"))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut budgets: Vec<_> = reserved
        .map(|budget| rtk_api::dto::BudgetTrace {
            request: budget.request,
            credentials: "not established by a sequencer claim".into(),
            assurance: "space slice only. Uncontrolled spend is advisory, no bound".into(),
            disputed: settled.as_ref().and_then(|(ledger, status)| {
                (ledger == &budget.ledger
                    && matches!(status, rtk_broker::budget::Settlement::Ambiguous))
                .then_some(budget.maximum)
            }),
            reserved: budget.maximum,
            settled: settled.as_ref().and_then(|(ledger, settlement)| {
                if ledger != &budget.ledger {
                    None
                } else {
                    match settlement {
                        rtk_broker::budget::Settlement::Usage { actual }
                        | rtk_broker::budget::Settlement::Reconcile { actual } => Some(*actual),
                        rtk_broker::budget::Settlement::Ambiguous => None,
                    }
                }
            }),
            unit: budget.ledger,
        })
        .into_iter()
        .collect();
    if let Some(request) = request_target {
        for charge in endpoint
            .request_charges(message.space, request)
            .await
            .map_err(domain)?
        {
            let row = charge.reservation;
            budgets.push(rtk_api::dto::BudgetTrace {
                request,
                unit: data_encoding::HEXLOWER.encode(&charge.ledger.0),
                credentials: credentials(charge.control).into(),
                assurance: assurance(charge.advisory).into(),
                reserved: row.maximum.amount(),
                settled: (row.state == rtk_delivery::ReservationState::Settled
                    && !row.maximum.unpriced())
                .then_some(row.settled),
                disputed: (row.state == rtk_delivery::ReservationState::Disputed
                    && !row.maximum.unpriced())
                .then_some(row.disputed),
            });
        }
    }
    let mut missing = Vec::new();
    let mut authority = Vec::new();
    let mut events = Vec::new();
    if let Some(client) = client {
        match authority_pages(&client, rtk_proto::Scope::Space(message.space)).await {
            Ok(entries) => {
                for (head, event) in entries {
                    if head.generation != trace.sequencer_generation {
                        continue;
                    }
                    authority.push(
                        rtk_api::dto::Rce::new(&head)
                            .map_err(|_| Error::malformed("authority head"))?,
                    );
                    events.push(authority_summary(&head, event.as_ref()));
                }
            }
            Err(error) if offline(&error) => missing.push("authority journal positions".into()),
            Err(error) => return Err(error),
        }
    } else {
        missing.push("authority journal positions".into());
    }
    crate::api::completed(
        operation,
        rtk_api::dto::ExplainResult {
            unknown: {
                if let Some(lost) = trace.reports_missing_through {
                    missing.push(format!(
                        "delivery reports in this space are incomplete through report {lost}"
                    ));
                }
                if trace.generation.0 == 0 || lineage.iter().any(|entry| entry.3.0 == 0) {
                    missing.push("authority generation at sequencing".into());
                }
                if trace.roles.is_none() {
                    missing.push("role version at sequencing".into());
                }
                if trace
                    .roles
                    .as_ref()
                    .is_none_or(|roles| roles.iter().any(|role| role.binding_seq.is_none()))
                {
                    missing.push("role binding authority entry".into());
                }
                if cached {
                    missing.push(
                        if request_target.is_some() {
                            "current attempt and outcome journal"
                        } else {
                            "current disclosure evidence journal"
                        }
                        .into(),
                    );
                }
                missing
            },
            target: input.target.clone(),
            detail: Some({
                let mut detail = serde_json::to_value(assembled.detail())
                    .map_err(|_| Error::malformed("explain detail"))?;
                let signed = endpoint.signed_receipts(message).await.map_err(domain)?;
                let hidden: Vec<_> = signed
                    .iter()
                    .filter(|r| r.statement.hidden_until().is_some())
                    .collect();
                if !hidden.is_empty() {
                    detail["hidden_under_floor"] = serde_json::to_value(hidden)
                        .map_err(|_| Error::malformed("hidden copies"))?;
                }
                let queue_claims: Vec<_> = signed
                    .iter()
                    .filter(|r| r.statement.queue_device().is_some())
                    .collect();
                if !queue_claims.is_empty() {
                    detail["queue_deletions"] = serde_json::to_value(queue_claims)
                        .map_err(|_| Error::malformed("queue deletions"))?;
                }
                if receipts.iter().any(rtk_proto::Receipt::files_remain) {
                    detail["files_after_deletion"] =
                        Value::String(rtk_retention::limits::FILES_REMAIN.into());
                }
                if let Some(proof) = endpoint.view_tombstone(message).await.map_err(domain)? {
                    detail["view_tombstone"] = serde_json::to_value(proof)
                        .map_err(|_| Error::malformed("view tombstone"))?;
                }
                detail["sender_privacy"] =
                    Value::String(rtk_policy::SENDER_PRIVACY_STATEMENT.into());
                if let Some(request) = request_target {
                    let snapshot = endpoint
                        .request_snapshot(message.space, request)
                        .await
                        .map_err(domain)?
                        .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))?;
                    let device = snapshot.claim.map(|claim| claim.0);
                    detail["request"]["executor"] =
                        enforcement_detail(endpoint, message.space, device).await?;
                    match endpoint.inherited_constraints(message.space, request).await {
                        Ok(constraints) => {
                            detail["request"]["constraints"] =
                                serde_json::json!(constraints.as_set())
                        }
                        Err(error) if error.outcome() == Outcome::DependencyMissing => {
                            detail["request"]["constraints_unknown"] =
                                serde_json::json!(Outcome::DependencyMissing);
                        }
                        Err(error) => return Err(domain(error)),
                    }
                    match endpoint.force_close_report(message.space, request).await {
                        Ok(report) => detail["request"]["force_close"] = serde_json::json!(report),
                        Err(error) if error.outcome() == Outcome::NotFound => {}
                        Err(error) => return Err(domain(error)),
                    }
                }
                if matches!(input.target, rtk_api::dto::ExplainTarget::Message(_)) {
                    detail["sender_enforcement"] =
                        enforcement_detail(endpoint, message.space, Some(trace.sender_device))
                            .await?;
                }
                detail["current_reporting"] = Value::String(
                    endpoint
                        .managed_policy(message.space)
                        .await
                        .map_err(domain)?
                        .reporting_label(),
                );
                if !attempt_records.is_empty() {
                    detail["effect_assurance"] = rtk_labels::guarantees::EFFECT_ASSURANCE.into();
                }
                detail["authority_events"] = Value::Array(events);
                if !lineage.is_empty() {
                    let roles = lineage.iter().map(|(request,_,_,_,roles)| {
                        serde_json::json!({"request":request,"roles":roles})
                    }).collect::<Vec<_>>();
                    detail["delegation_roles"] = Value::Array(roles);
                }
                if let Some(roles) = &trace.roles {
                    detail["sender_roles"] = serde_json::json!(roles);
                }
                if let Some(reason) = &trace.broker_wake_outcome
                    && trace.broker_wake_outcome != trace.wake_outcome
                {
                    detail["broker_wake_outcome"] = serde_json::json!(reason);
                }
                detail
            }),
            lifecycle,
            wake: Some(rtk_api::dto::WakeTrace {
                requested: trace.requested,
                granted: trace.granted,
                outcome: trace.wake_outcome.clone(),
                tier: receipts.iter().rev().find_map(rtk_proto::Receipt::tier),
            }),
            receipts: device_receipts,
            denials,
            budgets,
            attempts,
            outcomes,
            authority,
            burns: endpoint
                .message_tombstones(message)
                .await
                .map_err(domain)?
                .iter()
                .map(|tombstone| {
                    rtk_api::dto::Rce::new(tombstone)
                        .map_err(|_| Error::malformed("burn tombstone"))
                })
                .collect::<Result<_>>()?,
            delegations: lineage
                .into_iter()
                .map(|(request, principal, role_version, generation, _)| {
                    rtk_api::dto::DelegationTrace {
                        request,
                        principal,
                        role_version,
                        generation,
                    }
                })
                .collect(),
            generation: (trace.generation.0 != 0).then_some(trace.generation),
            role_version: trace.role_version(),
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

/// Key observations come from the existing authority owner; acceptance and current status
/// are separate properties, and no hardware provenance is inferred (PRD §4.11).
async fn external_key_metadata(
    operation: OperationId,
    id: rtk_api::dto::ControllerKeyId,
    diagram: bool,
    context: &Arc<DispatchContext>,
) -> Result<Option<Value>> {
    let runtime = context.endpoint()?;
    let (items, status) =
        super::key::views(context, &runtime, runtime.principal(), Some(id.into())).await?;
    let mut key = items
        .into_iter()
        .find(|key| key.key == id)
        .ok_or_else(|| Error::refused(Outcome::NotFound, "key"))?;
    let material = key.material.decode().map_err(domain)?;
    if matches!(material, rtk_proto::KeyMaterial::Ed25519(_)) && key.bindings.is_empty() {
        return Ok(None);
    }
    let accepted = !key.bindings.is_empty();
    if !accepted {
        match runtime.endpoint().controller_key_bindings(id.into()).await {
            Ok(bindings) => {
                key.bindings = bindings
                    .iter()
                    .map(|binding| rtk_api::dto::Rce::new(binding).map_err(domain))
                    .collect::<Result<Vec<_>>>()?;
            }
            Err(error) if error.outcome() == Outcome::NotFound => {}
            Err(error) => return Err(domain(error)),
        }
    }
    let kt_live = !key.revoked
        && runtime
            .endpoint()
            .key_binding_kt_is_live(id.into())
            .await
            .map_err(domain)?;
    let status_current = status.as_ref().is_some_and(|s| {
        !s.stale
            && s.high_water
                .as_ref()
                .is_some_and(|w| !w.statement.advisory_only)
    });
    let assurance = rtk_labels::ExternalKeyAssurance {
        signature_valid: accepted,
        algorithm_allowed: accepted,
        openpgp_binding_signature_valid: accepted
            && matches!(material, rtk_proto::KeyMaterial::OpenPgp { .. }),
        openpgp_back_signature_valid: accepted
            && matches!(material, rtk_proto::KeyMaterial::OpenPgp { .. }),
        webauthn_user_presence_or_verification: accepted
            && matches!(material, rtk_proto::KeyMaterial::Passkey { .. }),
        role_binding_live_at_fresh_kt_head: kt_live,
        hardware_provenance_claimed: false,
        external_revocation_verified: status_current,
        people_statements_advisory: true,
    };
    let mut properties = assurance.properties();
    for property in &mut properties {
        if (property.name.starts_with("OpenPGP")
            && !matches!(material, rtk_proto::KeyMaterial::OpenPgp { .. }))
            || (property.name.starts_with("WebAuthn")
                && !matches!(material, rtk_proto::KeyMaterial::Passkey { .. }))
        {
            property.assurance = rtk_labels::AssuranceLevel::NotProvided;
        } else if (!accepted
            && matches!(
                property.name.as_str(),
                "signature valid"
                    | "algorithm allowed"
                    | "OpenPGP binding and back-signatures valid"
                    | "WebAuthn user presence or verification"
            ))
            || (property.name == "external revocation verified" && status.is_none())
        {
            property.assurance = rtk_labels::AssuranceLevel::Unavailable;
        }
    }
    let mut result = metadata_result(rtk_api::dto::ExplainTarget::Key(id));
    result.detail = Some(
        serde_json::json!({"properties":properties,"role_binding_evidence":rtk_types::EvidenceStatus::Unreviewed,"binding_acceptance_scope":"Signature, algorithm, OpenPGP and WebAuthn properties describe the verified binding accepted by the identity authority. Current role and revocation status are separate observations.","external_status_stale":status.as_ref().map(|s|s.stale).or_else(||accepted.then_some(key.external_status_warning.is_some()))}),
    );
    if diagram {
        let roles = key
            .bindings
            .iter()
            .map(|b| b.decode().map(|b| b.role).map_err(domain))
            .collect::<Result<Vec<_>>>()?;
        let item = rtk_explain::explain::Item::Key(rtk_explain::explain::KeyReport::native(
            id.into(),
            roles,
            None,
        ));
        result.mermaid = Some(
            rtk_explain::diagram::mermaid(&assemble_metadata(runtime.endpoint(), &item)?)
                .map_err(domain)?,
        );
    }
    let attestation_only = !key.attestations.is_empty()
        && key
            .attestations
            .iter()
            .all(|a| a.purpose == rtk_proto::BindingRole::IdentityAttestation.kt_name());
    let revoked = key.revoked;
    result.key = Some(key);
    if !kt_live && !revoked && !attestation_only {
        return serde_json::to_value(rtk_api::dto::Response{operation,schema:operation.spec().schema_id(),reply:rtk_api::dto::Reply::Reported{outcome:Outcome::PolicyInputStale,result:Some(result),proposal_id:None,retry_after:None,reason:Some("Fresh witnessed KT role evidence is unavailable; binding acceptance and monitor observations are shown separately (PRD §4.11).".into())}}).map(Some).map_err(|_|Error::malformed("key evidence response"));
    }
    crate::api::completed(operation, result).map(Some)
}

fn receipt_trace(receipt: &rtk_proto::Receipt) -> Result<rtk_api::dto::ReceiptTrace> {
    let malformed = || Error::malformed("receipt");
    let rtk_proto::Issuer::Device(device) = receipt.issuer() else {
        return Err(malformed());
    };
    let kind = serde_json::to_value(receipt.kind()).map_err(|_| malformed())?;
    Ok(rtk_api::dto::ReceiptTrace {
        kind: kind.as_str().ok_or_else(malformed)?.to_owned(),
        device,
        tier: receipt.tier(),
        at: receipt.observed_at(),
        meaning: match receipt.wake_decision() {
            Some((_, granted, admitted)) if admitted < granted => format!(
                "This device lowered the wake from {granted} to {admitted} (recipient-policy)."
            ),
            Some((_, _, admitted)) => format!("This device admitted a {admitted} wake."),
            None if let Some(floor) = receipt.hidden_until() => format!(
                "This device hid the message and retained it under the floor in force until {} (milliseconds since the epoch).",
                floor.as_millis()
            ),
            None => rtk_retention::receipts::meaning(receipt.kind()).to_owned(),
        },
    })
}

fn metadata_result(target: rtk_api::dto::ExplainTarget) -> rtk_api::dto::ExplainResult {
    rtk_api::dto::ExplainResult {
        unknown: vec![],
        target,
        detail: None,
        lifecycle: vec![],
        wake: None,
        receipts: Vec::new(),
        denials: vec![],
        budgets: vec![],
        attempts: vec![],
        outcomes: vec![],
        authority: vec![],
        burns: vec![],
        delegations: vec![],
        generation: None,
        role_version: None,
        registration: None,
        secret: None,
        controller: None,
        revocation: None,
        key: None,
        bounds: vec![],
        mermaid: None,
    }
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
    state_value(&input.register, &message, current.unseen_base)?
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
            .register_versions(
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
        for (reference, unseen_base) in references {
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
            if let Some(value) = state_value(&input.register, &message, unseen_base)? {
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
    register: &str,
    message: &VisibleMessage,
    unseen_base: bool,
) -> Result<Option<rtk_api::dto::StateValue>> {
    let Payload::State(write) = &message.payload else {
        return Ok(None);
    };
    if write.register != register {
        return Ok(None);
    }
    Ok(Some(rtk_api::dto::StateValue {
        unseen_base,
        space: message.message.space,
        register: write.register.clone(),
        seq: message.message.seq,
        author: message.author,
        value: rtk_sdk::decode_untyped(&write.value).into(),
    }))
}

fn assemble_metadata(
    endpoint: &rtk_sdk::Endpoint,
    item: &rtk_explain::explain::Item,
) -> Result<rtk_explain::explain::ExplainReport> {
    rtk_explain::explain::assemble(
        rtk_explain::SnapshotId(rtk_crypto::sha256(
            &rtk_codec::to_vec(&item.target()).map_err(|_| Error::malformed("explain target"))?,
        )),
        endpoint.now(),
        rtk_explain::explain::Visibility::Object,
        item,
        &Default::default(),
    )
    .map_err(domain)
}

fn preflight_space(action: &rtk_api::dto::PreflightAction) -> Option<rtk_types::SpaceId> {
    use rtk_api::dto::PreflightAction::*;
    match action {
        Send(a) => Some(a.space),
        Link(a) => Some(a.space),
        Webhook(a) => Some(a.space),
        Bridge(a) => Some(a.space),
        Notify(a) => a.destinations.first().map(|destination| destination.space),
        Secret(a) => Some(a.metadata.space),
        SecretUse(a) => Some(a.space),
        Request(a) => Some(a.space),
        Space(_) | Template(_) | Budget(_) => None,
    }
}
/// What each recipient's published consent predicts; unpublished consent predicts nothing.
fn recipient_predictions(
    report: &rtk_explain::preflight::PreflightReport,
) -> Vec<rtk_api::dto::RecipientPrediction> {
    use rtk_explain::preflight::Decision;
    report
        .recipients
        .iter()
        .map(|recipient| rtk_api::dto::RecipientPrediction {
            principal: recipient.principal,
            reached: match recipient.decision {
                Decision::Allowed => rtk_api::dto::Prediction::Yes,
                Decision::Refused(_) => rtk_api::dto::Prediction::No,
                _ => rtk_api::dto::Prediction::Unknown,
            },
            flagged: match recipient.notification {
                Some(rtk_wake::NotificationLevel::Flag) => rtk_api::dto::Prediction::Yes,
                Some(_) => rtk_api::dto::Prediction::No,
                None => rtk_api::dto::Prediction::Unknown,
            },
            wake: recipient.wake.as_ref().map(|wake| wake.granted),
            outcome: recipient.consent_outcome.clone(),
        })
        .collect()
}
fn unavailable_guarantees(
    views: &[std::result::Result<rtk_labels::GuaranteeView, Outcome>],
) -> Result<Vec<rtk_api::dto::UnavailableGuarantee>> {
    let mut unavailable = Vec::new();
    for view in views {
        let view = view
            .as_ref()
            .map_err(|outcome| Error::refused(outcome.clone(), "guarantee evaluation"))?;
        let Some(reason) = &view.unavailable else {
            continue;
        };
        let entry = rtk_labels::guarantees::lookup(&view.record.id)
            .ok_or_else(|| Error::malformed("guarantee catalog"))?;
        let outcome = reason.outcome.clone().unwrap_or(Outcome::Unknown);
        // Some guarantees (including burn freshness) name no implementation
        // capability. Their bound is still part of core.security-bounds.
        let capabilities = if entry.capabilities.is_empty() {
            &["core.security-bounds"][..]
        } else {
            entry.capabilities
        };
        for capability in capabilities {
            unavailable.push(rtk_api::dto::UnavailableGuarantee {
                capability: capability
                    .parse()
                    .map_err(|_| Error::malformed("guarantee capability"))?,
                parameter: match &outcome {
                    Outcome::BoundViolated { parameter } => Some(*parameter),
                    _ => None,
                },
                condition: format!("{} — {}", entry.id, reason.reason),
                outcome: outcome.clone(),
            });
        }
    }
    Ok(unavailable)
}

fn evaluated_preflight(
    report: &rtk_explain::preflight::PreflightReport,
    quiet: &std::collections::BTreeSet<rtk_types::PrincipalId>,
) -> Result<rtk_api::dto::PreflightResult> {
    use rtk_explain::preflight::Decision;
    let outcome = match &report.decision {
        Decision::Refused(outcome)
        | Decision::Deferred(outcome)
        | Decision::Placeholder(outcome) => Some(outcome.clone()),
        Decision::Unknown(_) => Some(Outcome::Unknown),
        Decision::ObjectionWindow { .. } => Some(Outcome::CeremonyRequired),
        Decision::Allowed => None,
        _ => Some(Outcome::Unknown),
    };
    let effect = match &report.effect.classification {
        Ok(classification) => classification.class(),
        Err(_) if report.effect.declared == rtk_types::EffectClass::E1 => {
            rtk_types::EffectClass::E1
        }
        Err(_) => rtk_types::EffectClass::E3,
    };
    let mut unknown = Vec::<String>::new();
    let mut unavailable = unavailable_guarantees(&report.unavailable_guarantees)?;
    if report.effect.declared == rtk_types::EffectClass::E1
        && let Err(reason) = &report.effect.classification
    {
        let condition = if *reason == Outcome::Unknown {
            unknown.push("store.e1 live primary durability".into());
            "live primary durability unknown"
        } else {
            "E1 durability is unavailable in this session. Acknowledged writes may be lost on failover."
        };
        unavailable.push(rtk_api::dto::UnavailableGuarantee {
            capability: rtk_types::capabilities::STORE_E1
                .parse()
                .map_err(|_| Error::malformed("store.e1 capability"))?,
            parameter: None,
            condition: condition.into(),
            outcome: reason.clone(),
        });
    }
    if let Some(outcome) = outcome {
        unavailable.push(rtk_api::dto::UnavailableGuarantee {
            capability: "diag.preflight"
                .parse()
                .map_err(|_| Error::malformed("preflight capability"))?,
            parameter: None,
            condition: if report.authority.outcome().as_ref() == Some(&outcome) {
                "operation authority"
            } else if report.effect.approval.outcome().as_ref() == Some(&outcome) {
                "required approval"
            } else if report.burn_conflicts.contains(&outcome) {
                "retention envelope"
            } else if report
                .recipients
                .iter()
                .any(|r| r.decision.outcome().as_ref() == Some(&outcome))
            {
                "recipient decision"
            } else {
                "action policy"
            }
            .into(),
            outcome,
        });
    }
    if matches!(
        report.source,
        rtk_explain::preflight::SnapshotSource::CacheOnly
    ) {
        unknown.push("live policy and published consent refresh".into());
    }
    if !report.recipients.is_empty() {
        unknown.extend([
            "live broker wake budgets".into(),
            "recipient local wake ceilings".into(),
            "quiet hours that recipients do not show".into(),
        ]);
    }
    let mut recipients = recipient_predictions(report);
    for recipient in &mut recipients {
        if quiet.contains(&recipient.principal)
            && recipient
                .wake
                .is_some_and(|level| level > rtk_types::WakeLevel::None)
        {
            recipient.wake = None;
            recipient.flagged = rtk_api::dto::Prediction::Unknown;
            unknown.push(format!(
                "wake of {}, who shows quiet hours now",
                recipient.principal
            ));
        }
    }
    for recipient in &report.recipients {
        if matches!(recipient.decision, Decision::Unknown(_)) {
            unknown.push(format!("published consent for {}", recipient.principal));
        }
    }
    if report.effect.required_approvers > 0 {
        unknown.push("future approval signatures and consumption".into());
    }
    Ok(rtk_api::dto::PreflightResult {
        reservation_maximum: None,
        conditions: report.conditions.clone(),
        unknown,
        snapshot: rtk_api::dto::PolicySnapshotId(report.snapshot_id.0),
        cached_only: matches!(
            report.source,
            rtk_explain::preflight::SnapshotSource::CacheOnly
        ),
        advisory: true,
        label: report.labels.decision.label,
        open_paths: report
            .labels
            .decision
            .open_paths
            .iter()
            .map(|path| path.description.clone())
            .collect(),
        label_history: report
            .labels
            .history
            .ranges()
            .iter()
            .map(|range| rtk_api::dto::LabelHistoryEntry {
                seq: range.from.seq,
                label: range.decision.label,
                profile: range.profile.into(),
                reasons: range
                    .decision
                    .open_paths
                    .iter()
                    .map(|path| path.description.clone())
                    .collect(),
            })
            .collect(),
        destinations: report
            .destinations
            .destinations
            .iter()
            .chain(&report.destinations.notify)
            .map(|destination| destination.destination.clone())
            .collect(),
        recipients,
        burn_conflicts: report.burn_conflicts.clone(),
        registration: None,
        secrets: vec![],
        aggregate_rate: None,
        effect,
        approval_required: report.effect.required_approvers != 0,
        ceremony_required: report.effect.ceremony_required,
        unavailable,
        andons: Vec::new(),
        absence_warning: None,
        space_creation: None,
        template_policy: None,
    })
}
fn reported_preview(
    operation: OperationId,
    outcome: Outcome,
    result: rtk_api::dto::PreflightResult,
    reason: &str,
) -> Result<Value> {
    let mut response = crate::api::reported(operation, outcome, None, Some(reason))?;
    response["reply"]["result"] =
        serde_json::to_value(result).map_err(|_| Error::malformed("preflight response"))?;
    Ok(response)
}

fn local_preview(
    label: rtk_types::ConfidentialityLabel,
    snapshot: [u8; 32],
) -> rtk_api::dto::PreflightResult {
    use rtk_api::dto::*;
    PreflightResult {
        reservation_maximum: None,
        conditions: Default::default(),
        unknown: vec![],
        snapshot: PolicySnapshotId(snapshot),
        cached_only: true,
        advisory: true,
        label,
        open_paths: vec![],
        label_history: vec![],
        destinations: vec![],
        recipients: vec![],
        burn_conflicts: vec![],
        registration: None,
        secrets: vec![],
        aggregate_rate: None,
        effect: rtk_types::EffectClass::E1,
        approval_required: false,
        ceremony_required: false,
        unavailable: vec![],
        andons: vec![],
        template_policy: None,
        absence_warning: None,
        space_creation: None,
    }
}
async fn preflight_other(
    operation: OperationId,
    input: rtk_api::dto::PreflightRequest,
    context: &DispatchContext,
) -> Result<Value> {
    use rtk_api::dto::*;
    use rtk_explain::preflight::ActionKind;
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    if let PreflightAction::Budget(budget) = &input.action {
        let rtk_delivery::BudgetCommand::Reserve {
            ledger,
            space,
            request,
            input,
        } = budget
            .command
            .decode()
            .map_err(|_| Error::malformed("budget command"))?
        else {
            return Err(Error::malformed("preflight expects a reservation"));
        };
        let info = endpoint.space_info(space).await.map_err(domain)?;
        let (snapshot, decision) = endpoint
            .preview_reservation(ledger, space, request, input, None)
            .await
            .map_err(domain)?;
        let mut result = local_preview(info.label, snapshot);
        let restricted = if let Some(caller) = context.caller {
            context.agents.is_managed().await && !context.agents.is_owner(caller.token).await
        } else {
            false
        };
        match if restricted {
            Err(Outcome::PolicyDenied)
        } else {
            decision
        } {
            Ok(Some(amount)) => result.reservation_maximum = Some(amount),
            Ok(None) => result
                .unknown
                .push("advisory ledger has no defensible maximum".into()),
            Err(outcome) => result.unavailable.push(UnavailableGuarantee {
                capability: "diag.preflight"
                    .parse()
                    .map_err(|_| Error::malformed("preflight capability"))?,
                parameter: None,
                condition: "monetary reservation".into(),
                outcome,
            }),
        }
        return crate::api::completed(operation, result);
    }
    if let PreflightAction::Space(create)
    | PreflightAction::Template(TemplateApplyRequest { create }) = &input.action
    {
        let (document, kind, options) =
            super::space::creation_plan(&runtime, create.clone()).await?;
        let (preview, label) = endpoint
            .preview_named_space(document, kind, options)
            .await
            .map_err(domain)?;
        let mut editable = create.clone();
        editable.policy = preview.policy;
        editable.keep_little = false;
        editable.default_burn = preview.default_burn.map(|burn| BurnChoice {
            triggers: burn.triggers.triggers().to_vec(),
            hide_until_floor: burn.hide_until_floor,
        });
        editable.retention = preview.retention;
        editable.required_capabilities = preview.group.required.into_iter().collect();
        editable.kt_max_staleness = preview.kt_max_staleness;
        editable.verified_within = preview.verified_within.map(|policy| match policy {
            rtk_sdk::VerifiedWithin::ByLabel => VerifiedWithinPolicy::ByLabel,
            rtk_sdk::VerifiedWithin::Off => VerifiedWithinPolicy::Off,
            rtk_sdk::VerifiedWithin::Within(age) => VerifiedWithinPolicy::Within(age),
        });
        let snapshot = rtk_crypto::sha256(
            &rtk_codec::to_vec(&(&editable, label))
                .map_err(|_| Error::malformed("template preview"))?,
        );
        let mut result = local_preview(label, snapshot);
        result
            .open_paths
            .extend(rtk_sdk::archive_warning(&preview.group.history).map(str::to_owned));
        result.absence_warning = create.keep_little.then(|| KEEP_LITTLE_WARNING.to_owned());
        result.template_policy = editable.policy.clone();
        result.space_creation = Some(editable);
        return crate::api::completed(operation, result);
    }
    let space =
        preflight_space(&input.action).ok_or_else(|| Error::malformed("preflight destinations"))?;
    let me = runtime.principal();
    let info = endpoint.space_info(space).await.map_err(domain)?;
    let rights = endpoint
        .authority_view(space, me)
        .await
        .map_err(domain)?
        .rights;
    let mut registration = None;
    let mut withheld_unknown = Vec::new();
    let mut registration_error = None;
    let mut secrets = Vec::new();
    let mut rates = None;
    let mut custody_unknown = Vec::<String>::new();
    let mut use_effect = None;
    let mut held_snapshot = None;
    #[cfg(feature = "notify")]
    let mut provider_snapshot = None;
    let mut capability = None;
    let (op, args, kind) = match &input.action {
        PreflightAction::Link(link) => {
            let (mode, expiry) = super::link::serving_defaults(&runtime, link).await?;
            let gateway = super::link::gateway_of(link)?;
            if link.shortener.is_some() {
                super::link::shortener_of(link, context).await?;
            }
            let (mut request, withheld) = endpoint
                .preview_link(
                    space,
                    link.messages.clone(),
                    rtk_policy::LinkRequest {
                        level: link.level,
                        verb: link.verb,
                        retrieval: mode,
                        expiry: Some(expiry),
                        ceiling_rights: link.rights.iter().cloned().collect(),
                        reader: rtk_types::ReachClass::R3,
                        approve_on_redeem: link
                            .join
                            .as_ref()
                            .map(|join| join.approve_on_redeem)
                            .or_else(|| link.enroll.as_ref().map(|enroll| enroll.approve_on_redeem))
                            .unwrap_or_default(),
                        gateway: gateway.map(|g| g.declaration),
                        ..Default::default()
                    },
                )
                .await
                .map_err(domain)?;
            // Creation skips disallowed sources before evaluating the remaining scope.
            request.author_allows = true;
            registration = Some(RegistrationPrediction {
                level: Some(link.level),
                kind: Some(RegistrationKind::Link(link.verb)),
                mode: Some(RegistrationMode::Link(mode)),
                readers: link.gateway.into_iter().collect(),
                disclosure: match link.level {
                    rtk_types::LinkLevel::L0 => "instructions only",
                    rtk_types::LinkLevel::L1 | rtk_types::LinkLevel::L2 => {
                        "holders of the age link"
                    }
                    _ => "gateway operator and credential holders",
                }
                .into(),
                withheld_authors: withheld.into_iter().collect(),
                forbidding_rule: None,
            });
            (
                format!("link:create:{:?}", link.level),
                rtk_codec::to_vec(link),
                ActionKind::Link(request),
            )
        }
        PreflightAction::Notify(notify) => {
            registration = Some(RegistrationPrediction { level: None, kind: Some(RegistrationKind::Notify), mode: Some(RegistrationMode::Notify(notify.cadence.clone())), readers: vec![me],
                disclosure: "recipient-owned fixed schema activity notices; mention and reply opt-ins derive events from sealed content".into(), withheld_authors: vec![], forbidding_rule: None });
            (
                "send".into(),
                rtk_codec::to_vec(notify),
                ActionKind::Notify(rtk_delivery::NotifyAuthorization {
                    registration: Ok(()),
                    space_policy: Ok(()),
                    event_opted_in: true,
                    burn: Ok(()),
                }),
            )
        }
        PreflightAction::Bridge(bridge) => {
            let preview = super::bridge::preflight(context, bridge).await?;
            let authorization = preview.authorization;
            let relay_sealed = preview.mode == rtk_proto::BridgeMode::RelaySealed;
            let projections = endpoint
                .consent_projections(space, info.members.iter().copied().collect())
                .await
                .map_err(domain)?;
            let freshness = endpoint
                .security_bounds()
                .await
                .map_err(domain)?
                .consent_freshness();
            let mut withheld_authors = Vec::new();
            let now = endpoint.now();
            for &author in &info.members {
                if author == me {
                    if !preview.own_consent {
                        withheld_authors.push(author);
                    }
                    continue;
                }
                // Remote publications name attachments. A private platform rule could
                // authorize a future attachment when the author next publishes.
                let published = preview.registration.and_then(|id| {
                    projections
                        .fresh(author, space, now, freshness)
                        .map(|projection| projection.bridge_attachments.contains(&id))
                });
                if published != Some(true) {
                    withheld_authors.push(author);
                }
                if published.is_none() {
                    withheld_unknown.push(format!("bridge opt-in for {author}"));
                }
            }
            let forbidding_rule = if authorization.direct_space {
                Some("bridge attachments require a group space".into())
            } else if let Err(outcome) = &authorization.attachment {
                Some(format!("bridge attachment checks: {outcome}"))
            } else {
                authorization
                    .approval
                    .as_ref()
                    .err()
                    .map(|outcome| format!("space approval: {outcome}"))
            };
            let assurance = super::bridge::assurance(
                endpoint,
                space,
                preview.mode,
                bridge.platform,
                &bridge.operator,
                &bridge.infrastructure,
            )
            .await;
            registration = Some(RegistrationPrediction {
                level: None,
                kind: Some(RegistrationKind::Bridge),
                mode: Some(RegistrationMode::Bridge(preview.mode)),
                readers: vec![bridge.principal],
                disclosure: format!(
                    "{}, of what an opted-in author's message carries; attaching opts no author in",
                    assurance.statement
                ),
                withheld_authors,
                forbidding_rule,
            });
            (
                "bridge:attach".into(),
                rtk_codec::to_vec(bridge),
                ActionKind::Bridge {
                    authorization,
                    relay_sealed,
                },
            )
        }
        PreflightAction::Webhook(webhook) => {
            registration_error = super::webhook::check_registration(webhook, &rights, endpoint)
                .await
                .err();
            let mut withheld_authors = Vec::new();
            if webhook.kind == WebhookKind::Egress {
                let freshness = endpoint
                    .security_bounds()
                    .await
                    .map_err(domain)?
                    .consent_freshness();
                let projections = endpoint
                    .consent_projections(space, info.members.iter().copied().collect())
                    .await
                    .map_err(domain)?;
                let now = endpoint.now();
                for &author in &info.members {
                    let projection = projections.fresh(author, space, now, freshness);
                    if projection.is_none() {
                        withheld_unknown.push(format!("webhook consent for {author}"));
                    }
                    if !projection.is_some_and(|p| p.value == rtk_proto::DerivativeValue::Allow) {
                        withheld_authors.push(author);
                    }
                }
            }
            let mut mode = webhook.stance.clone();
            let mut disclosure = String::from(if webhook.kind == WebhookKind::Ping {
                "content-free activity ping"
            } else {
                "the declared webhook recipient keeps what it receives"
            });
            if webhook.kind == WebhookKind::Egress
                && let Some(reason) = super::webhook::stance(&mode)
                    .qualified(&Default::default())
                    .downgrade_reason()
            {
                mode = WebhookStance::E3AtMostOnce;
                disclosure.push_str(". ");
                disclosure.push_str(&reason);
            }
            registration = Some(RegistrationPrediction {
                level: None,
                kind: Some(RegistrationKind::Webhook(webhook.kind.clone())),
                mode: Some(RegistrationMode::Webhook(mode)),
                readers: webhook.device.map(|_| me).into_iter().collect(),
                disclosure,
                withheld_authors,
                forbidding_rule: registration_error.as_ref().map(|error| {
                    error
                        .context()
                        .unwrap_or("webhook registration policy")
                        .into()
                }),
            });
            (
                "webhook:register".into(),
                rtk_codec::to_vec(webhook),
                ActionKind::Operation,
            )
        }
        PreflightAction::Request(request) => {
            if request.deadline <= endpoint.now() {
                return Err(Error::refused(Outcome::TimedOut, "request deadline"));
            }
            capability = request
                .capability_ref
                .as_ref()
                .map(Rce::decode)
                .transpose()
                .map_err(|_| Error::malformed("request capability"))?;
            (
                request.operation.clone(),
                // Exactly the bytes the submission would seal.
                Ok(endpoint
                    .encode_arguments(&request.operation, &request.args)
                    .map_err(domain)?),
                ActionKind::Operation,
            )
        }
        PreflightAction::Secret(secret) => {
            if secret.source == SecretInputSource::Custodian {
                super::secret::check_entry(context, secret, runtime.principal())?;
            }
            let metadata = &secret.metadata;
            // What `secret.put` refuses a bridge.
            let unbound = crate::secret_state::require_bound(runtime.enrolls_as(), false)
                .err()
                .map(|error| error.outcome());
            let mut channels = Vec::new();
            let peer = context.custodian.as_ref();
            // The class `secret.put` gives each use under the reviews this custodian has recorded.
            let mut bound_classes = Vec::new();
            let mut contained_classes = Vec::new();
            if let Some(peer) = peer
                && let Ok(uses) = super::secret::use_clauses(&metadata.policy, None)
            {
                for clause in super::secret::classed(peer, uses).await? {
                    match clause.form {
                        rtk_secrets::policy::UseForm::Bound { .. } => {
                            bound_classes.push(clause.class);
                        }
                        rtk_secrets::policy::UseForm::Contained { .. } => {
                            contained_classes.push(clause.class);
                        }
                        _ => {}
                    }
                }
            }
            if !metadata.policy.bound_uses.is_empty()
                && let Some(peer) = peer
            {
                let rtk_custodian::protocol::GateAnswer::AdapterClasses(classes) = peer
                    .gate(rtk_custodian::protocol::GateCall::AdapterClasses {
                        operations: metadata
                            .policy
                            .bound_uses
                            .iter()
                            .map(|clause| (clause.adapter.clone(), clause.operation.clone()))
                            .collect(),
                    })
                    .await?
                else {
                    return Err(Error::malformed("adapter metadata reply"));
                };
                if classes.len() != metadata.policy.bound_uses.len() {
                    return Err(Error::malformed("adapter metadata count"));
                }
                for (index, class) in classes.into_iter().enumerate() {
                    channels.push((
                        SecretMode::Bound,
                        class.map(|(class, _)| bound_classes.get(index).copied().unwrap_or(class)),
                        class.is_none().then_some(Outcome::SecretUseDenied {
                            reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
                        }),
                    ));
                }
            } else if !metadata.policy.bound_uses.is_empty() {
                custody_unknown.push("custodian adapter classes".into());
                channels.extend(
                    metadata
                        .policy
                        .bound_uses
                        .iter()
                        .map(|_| (SecretMode::Bound, None, None)),
                );
            }
            channels.extend((0..metadata.policy.contained_uses.len()).map(|index| {
                let class = contained_classes
                    .get(index)
                    .copied()
                    .unwrap_or(rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4));
                (SecretMode::Contained, Some(class), unbound.clone())
            }));
            if !metadata.policy.veiled_uses.is_empty() {
                // Veiled uses run only where this host constructs T-CELL (§7.11).
                let unavailable = if let Some(peer) = peer {
                    matches!(
                        peer.describe().await?.t_cell,
                        rtk_custodian::TCellStatus::Unavailable { .. }
                    )
                    .then_some(Outcome::CapabilityAbsent)
                } else {
                    custody_unknown.push("custodian T-CELL availability".into());
                    None
                };
                let outcome = unbound.or(unavailable);
                channels.extend(metadata.policy.veiled_uses.iter().map(|_| {
                    (
                        SecretMode::Contained,
                        Some(rtk_types::UseClass::Veiled),
                        outcome.clone(),
                    )
                }));
            }
            if channels.is_empty() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "secret use policy is empty",
                ));
            }
            // An unavailable adapter can prevent building the policy. The individual
            // channel predictions still explain that refusal and the other declared uses.
            let evidence = if let Some(peer) = peer
                && let Ok(uses) = super::secret::use_clauses(&metadata.policy, None)
            {
                rates = aggregate_rate(&uses, metadata.recipients.len())?;
                super::secret::classify(peer, metadata, &uses).await?
            } else {
                custody_unknown.push("organization custody floor".into());
                super::secret::declared_evidence(metadata)
            };
            for (principal, kind, declaration) in endpoint
                .preflight_recipient_classes(space, metadata.recipients.clone())
                .await
                .map_err(domain)?
            {
                // A device's certified custodian can differ from its general declaration.
                // Use only cached evidence. Execution may refresh it and request consent.
                let custody = if principal == me {
                    declaration
                        .map(|d| (d.enforcement, d.custodian))
                        .ok_or(Outcome::UnsupportedForRecipient)
                } else {
                    endpoint
                        .secret_recipient_on(
                            space,
                            principal,
                            metadata.recipient_devices.get(&principal).copied(),
                            None,
                        )
                        .await
                        .map(|r| (r.enforcement, r.class))
                        .map_err(|_| Outcome::Unknown)
                };
                for (mode, class, grammar) in &channels {
                    let result = custody.clone().and_then(|(enforcement, custodian)| {
                        rtk_secrets::custody::check_recipient(
                            &evidence,
                            rtk_secrets::custody::RecipientPath {
                                mode: if *mode == SecretMode::Bound {
                                    rtk_secrets::custody::CarryMode::S2Bound
                                } else {
                                    rtk_secrets::custody::CarryMode::S2Contained
                                },
                                agent: kind == rtk_proto::PrincipalKind::Agent,
                                enforcement,
                                custody: rtk_secrets::custody::Custody {
                                    class: custodian,
                                    basis: rtk_secrets::custody::ClassBasis::Declared,
                                },
                                veiled: *class == Some(rtk_types::UseClass::Veiled),
                                signed_same_host_ack: false,
                                require_attested: metadata.policy.require_attested,
                            },
                        )
                        .map_err(|error| error.outcome())
                    });
                    let outcome = grammar
                        .clone()
                        .or(result.err())
                        .or_else(|| (principal != me).then_some(Outcome::Unknown));
                    secrets.push(SecretPrediction {
                        alternative: (outcome == Some(Outcome::UnsupportedForRecipient))
                            .then(|| super::secret::recipients::ALTERNATIVES.to_owned()),
                        principal,
                        mode: *mode,
                        use_class: *class,
                        reveal_equivalent: *class
                            == Some(rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4)),
                        // A use that can be nobody's here is refused before anything about who
                        // would receive it, as the import refuses it.
                        outcome,
                    });
                }
            }
            if metadata.policy.expiry <= endpoint.now() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "secret policy expiry",
                ));
            }
            (
                "send".into(),
                rtk_codec::to_vec(metadata),
                ActionKind::Operation,
            )
        }
        PreflightAction::SecretUse(secret) => {
            // The creator can preview an upload before activation, or a
            // confirmed use before the first delivery to custody. A denied
            // panel never falls through to the local policy.
            let (policy, limit) = match held_page(context, secret.handle, 0).await? {
                Some(panel) => {
                    held_snapshot = Some(
                        rtk_proto::tagged_digest(
                            "ratatoskr.preflight.custody/1",
                            &(
                                secret.handle,
                                panel.policy.generation,
                                panel.held_for,
                                panel.revoked,
                                panel.burned,
                                panel.handle.budget_remaining(),
                                &panel.rate_refusals,
                            ),
                        )
                        .map_err(domain)?,
                    );
                    let limit = if panel.revoked || panel.burned {
                        Some(Outcome::PolicyDenied)
                    } else if panel.held_for != me {
                        None
                    } else {
                        panel
                            .rate_refusals
                            .into_iter()
                            .find_map(|(name, outcome)| {
                                (name == secret.use_name).then_some(outcome)
                            })
                            .or_else(|| {
                                (panel.handle.budget_remaining() == Some(0))
                                    .then_some(Outcome::SecretBudgetExhausted)
                            })
                    };
                    (panel.policy, limit)
                }
                None => {
                    let record = crate::bound_use::usable(context, secret.handle).await?;
                    if record.space != secret.space || record.policy.creator != me {
                        return Err(Error::refused(Outcome::NotFound, "secret metadata"));
                    }
                    (record.policy, None)
                }
            };
            rates = aggregate_rate(&policy.uses, policy.recipients.len())?;
            let clause = policy
                .uses
                .iter()
                .find(|clause| clause.name == secret.use_name)
                .ok_or_else(|| Error::refused(Outcome::PolicyDenied, "secret use policy"))?;
            use_effect = Some(clause.effect);
            #[cfg(feature = "notify")]
            let outcome = match crate::secret_use::preview(secret, context).await {
                Err(error) => Some(error.outcome()),
                Ok(None) => None,
                Ok(Some((ledger, cost, model))) => match endpoint
                    .preview_reservation(ledger, space, secret.request, cost, Some(model))
                    .await
                {
                    Ok((snapshot, decision)) => {
                        provider_snapshot =
                            Some((snapshot, decision.as_ref().ok().copied().flatten()));
                        decision.err()
                    }
                    Err(error) => Some(error.outcome()),
                },
            };
            #[cfg(not(feature = "notify"))]
            let outcome = Some(Outcome::CapabilityAbsent);
            secrets.push(SecretPrediction {
                principal: me,
                mode: if matches!(clause.form, rtk_secrets::policy::UseForm::Bound { .. }) {
                    SecretMode::Bound
                } else {
                    SecretMode::Contained
                },
                use_class: Some(clause.class),
                reveal_equivalent: clause.class
                    == rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4),
                outcome: outcome.or(limit),
                alternative: None,
            });
            (
                "secret.use".into(),
                rtk_codec::to_vec(&secret.args),
                ActionKind::Operation,
            )
        }
        _ => return Err(Error::malformed("preflight action")),
    };
    let mut action = rtk_policy::OperationRequest::new(
        op,
        args.map_err(|_| Error::malformed("preflight arguments"))?,
    );
    let (kind, request_facts) = if let PreflightAction::Request(request) = &input.action {
        action.thread = Some(request.thread);
        action.wake_requested = request.wake;
        let (audience, wake) = super::request::routing(Some(endpoint), request).await?;
        action.target = audience.sole_target();
        (
            ActionKind::Send(wake),
            Some(rtk_sdk::RequestPreviewInput {
                audience,
                deadline: request.deadline,
                reproducible: request.independently_reproducible_evidence,
                parent: request.parent_request,
                claim: request
                    .budget_claim
                    .as_ref()
                    .map(|claim| rtk_proto::BudgetClaim {
                        ledger: claim.ledger.clone(),
                        amount: claim.amount,
                    }),
            }),
        )
    } else {
        (kind, None)
    };
    let endpoint = diagnostic_endpoint(context, endpoint, None).await;
    let evaluated = if let PreflightAction::Notify(notify) = &input.action {
        let platform = super::notify::notify_platform(notify.platform).ok_or_else(|| {
            Error::refused(Outcome::CapabilityAbsent, "notify platform milestone")
        })?;
        endpoint
            .preview_notify(
                notify.destinations.iter().map(|d| d.space).collect(),
                platform.into(),
                action,
                kind,
            )
            .await
    } else {
        endpoint
            .preview_operation(space, action, kind, capability, request_facts)
            .await
    }
    .map_err(domain)?;
    let report = evaluated.report;
    let mut result = evaluated_preflight(&report, &evaluated.quiet)?;
    if result.cached_only
        && let PreflightAction::Notify(notify) = &input.action
    {
        for destination in &notify.destinations {
            result
                .unknown
                .push(format!("notify policy refresh for {:?}", destination.space));
        }
    }
    result.andons = super::governance::andon_views(evaluated.andons);
    if let PreflightAction::Request(request) = &input.action {
        if request.capability_ref.is_none() {
            result.unknown.push("issuance of request capability".into());
        }
        for target in &request.targets {
            if !result
                .recipients
                .iter()
                .any(|recipient| recipient.principal == *target)
            {
                result.recipients.push(RecipientPrediction {
                    principal: *target,
                    reached: Prediction::Unknown,
                    flagged: Prediction::Unknown,
                    wake: None,
                    outcome: Some(Outcome::Unknown),
                });
                result
                    .unknown
                    .push(format!("membership and consent for {target}"));
            }
        }
    }
    if let (Some(registration), Some(link)) = (&mut registration, &report.link) {
        registration.forbidding_rule = link.forbidden_reason.map(|rule| format!("{rule:?}"));
    }
    result.registration = registration;
    result.unknown.extend(withheld_unknown);
    if let Some(error) = registration_error {
        return reported_preview(
            operation,
            error.outcome(),
            result,
            error.context().unwrap_or("webhook registration policy"),
        );
    }
    #[cfg(feature = "notify")]
    if let Some((snapshot, maximum)) = provider_snapshot {
        result.snapshot.0 = rtk_proto::tagged_digest(
            "ratatoskr.preflight.provider/1",
            &(result.snapshot.0, snapshot),
        )
        .map_err(domain)?;
        if maximum.is_none() && secrets.iter().all(|s| s.outcome.is_none()) {
            result
                .unknown
                .push("advisory ledger has no defensible maximum".into());
        }
        result.reservation_maximum = maximum;
    }
    if let Some(held) = held_snapshot {
        result.snapshot.0 = rtk_proto::tagged_digest(
            "ratatoskr.preflight.secret-use/1",
            &(result.snapshot.0, held),
        )
        .map_err(domain)?;
    }
    if let Some(effect) = use_effect {
        result.effect = effect;
        result.unknown.push("Existing request results, live authority, changes to the custodian limits and budget reservations are checked at execution".into());
        if secrets
            .iter()
            .any(|prediction| prediction.outcome == Some(Outcome::CeremonyRequired))
        {
            result.approval_required = true;
            result.ceremony_required = true;
        }
    }
    if matches!(input.action, PreflightAction::Secret(_))
        && secrets.iter().any(|s| s.outcome == Some(Outcome::Unknown))
    {
        result.unknown.push(
            "Recipient custodian verification and individual consent are required at creation"
                .into(),
        );
    }
    result.unknown.extend(custody_unknown);
    result.secrets = secrets;
    result.aggregate_rate = rates;
    crate::api::completed(operation, result)
}

pub(super) async fn authority_pages(
    client: &rtk_sdk::BrokerClient,
    scope: rtk_proto::Scope,
) -> Result<Vec<(rtk_proto::JournalHead, Option<rtk_proto::AuthorityEvent>)>> {
    let mut after = 0;
    let mut entries = Vec::new();
    loop {
        let page: rtk_broker::wire::AuthorityHeads = match scope {
            rtk_proto::Scope::Space(space) => client
                .request(
                    &rtk_broker::wire::AuthorityHeadsRead { space, after },
                    std::time::Duration::from_secs(30),
                )
                .await
                .map_err(domain)?,
            rtk_proto::Scope::Principal(principal) => client
                .request(
                    &rtk_broker::wire::PrincipalAuthorityHeadsRead { principal, after },
                    std::time::Duration::from_secs(30),
                )
                .await
                .map_err(domain)?,
            _ => return Err(Error::malformed("authority diagnostic scope")),
        };
        if page.heads.is_empty() {
            break;
        }
        for head in page.heads {
            if head.scope != scope || head.position <= after {
                return Err(Error::malformed("authority diagnostic cursor"));
            }
            after = head.position;
            let event = page
                .events
                .iter()
                .find(|(observed, _)| *observed == head)
                .map(|(_, event)| event.clone());
            entries.push((head, event));
        }
        if entries.len() > 100_000 {
            return Err(Error::refused(
                Outcome::Overloaded,
                "authority diagnostic size",
            ));
        }
    }
    Ok(entries)
}

/// The relays in this page of the ledger: to whom, when, and how many uses went along.
fn relayed(
    panel: &rtk_custodian::lifecycle::Explanation,
) -> impl Iterator<Item = (rtk_types::PrincipalId, rtk_types::Timestamp, u64)> + '_ {
    panel.ledger.iter().filter_map(|entry| {
        let rtk_custodian::LedgerEvent::Relay { transferred, .. } = entry.statement.event else {
            return None;
        };
        // The ledger names the recipient in its canonical form.
        let to = entry.statement.destination.parse().ok()?;
        Some((to, entry.statement.at, transferred))
    })
}

fn use_rate(rate: rtk_secrets::budget::Rate) -> rtk_explain::UseRate {
    rtk_explain::UseRate {
        uses: rate.count,
        per: rate.per,
    }
}

/// What preflight says of the rates of a secret that `custodians` hold.
fn aggregate_rate(
    uses: &[rtk_secrets::policy::UseClause],
    custodians: usize,
) -> Result<Option<rtk_api::dto::SecretUseRate>> {
    let total = rtk_secrets::budget::Rate::total(uses.iter().map(|clause| clause.rate), custodians)
        .map_err(domain)?;
    total
        .map(|rate| {
            Ok(rtk_api::dto::SecretUseRate {
                uses: u32::try_from(rate.count).map_err(|_| {
                    Error::refused(Outcome::PolicyDenied, "aggregate rate overflow")
                })?,
                per: rate.per,
            })
        })
        .transpose()
}

fn secret_item(
    panel: &rtk_custodian::lifecycle::Explanation,
    now: rtk_types::Timestamp,
) -> Result<rtk_explain::explain::Item> {
    use rtk_explain::explain::*;
    let policy = &panel.policy;
    let mut facts = rtk_labels::guarantees::Observations::default();
    facts.record_v_quorum(panel.v_quorum);
    let guarantee = |id| facts.view(id, None).map_err(domain);
    let mut uses = Vec::new();
    let mut echoes = Vec::new();
    for signed in &panel.ledger {
        let entry = &signed.statement;
        if entry.echo_detected {
            echoes.push(EchoRecord {
                at: entry.at,
                attempt: entry.attempt,
            });
        }
        let Some(class) = entry.use_class else {
            continue;
        };
        let charge = match entry.stamp {
            Some(rtk_secrets::budget::SpendStamp::Partitioned { slice, ordinal }) => {
                UseCharge::Slice {
                    id: slice.0,
                    ordinal,
                }
            }
            Some(rtk_secrets::budget::SpendStamp::Sequenced { slot, .. }) => UseCharge::Register {
                slot: rtk_types::Seq(slot),
            },
            _ => UseCharge::Uncounted,
        };
        uses.push(SecretUse {
            at: entry.at,
            class,
            destination: None,
            destination_label: entry.destination.clone(),
            charge,
            outcome: entry.outcome.clone().map_or(
                UseOutcome::Done {
                    ledger_ordinal: entry.seq,
                    echo_detected: entry.echo_detected,
                },
                UseOutcome::Reported,
            ),
            reveal_equivalent: entry.reveal_equivalent,
            attempt: entry.attempt,
        });
    }
    let mut opacity = Vec::new();
    for clause in &policy.uses {
        let id = rtk_labels::guarantees::secret_opacity(clause.class);
        if !opacity.contains(&id) {
            opacity.push(id);
        }
    }
    let rate = |custodians| {
        rtk_secrets::budget::Rate::total(policy.uses.iter().map(|clause| clause.rate), custodians)
            .map(|rate| rate.map(use_rate))
            .map_err(domain)
    };
    let each = rate(1)?;
    Ok(Item::Secret(Box::new(SecretReport {
        handle: panel.handle.clone(),
        mode: match panel.mode {
            rtk_secrets::custody::CarryMode::S1 => rtk_explain::preflight::SecretMode::S1,
            rtk_secrets::custody::CarryMode::S2Bound => rtk_explain::preflight::SecretMode::S2Bound,
            rtk_secrets::custody::CarryMode::S2Contained => {
                rtk_explain::preflight::SecretMode::S2Contained
            }
            rtk_secrets::custody::CarryMode::S3 => rtk_explain::preflight::SecretMode::S3,
        },
        budget: SecretBudget {
            mode: match policy.budget.mode {
                rtk_secrets::budget::BudgetMode::None => SecretBudgetMode::None,
                rtk_secrets::budget::BudgetMode::Partitioned => SecretBudgetMode::Partitioned,
                rtk_secrets::budget::BudgetMode::Sequenced => SecretBudgetMode::Sequenced,
            },
            count: policy.budget.count,
            spent: panel.spent,
            remaining_as_of: now,
            rates: policy
                .recipients
                .iter()
                .filter_map(|recipient| {
                    Some(CustodianRate {
                        custodian: recipient.device?,
                        rate: each?,
                    })
                })
                .collect(),
            aggregate_rate: rate(policy.recipients.len())?,
        },
        policy: SecretPolicy {
            generation: policy.generation,
            expiry: policy.expires,
            allowed_uses: panel.handle.uses().to_vec(),
            destinations: vec![],
            relay_to: policy
                .relay
                .as_ref()
                .map(|relay| {
                    relay
                        .targets
                        .iter()
                        .filter_map(|target| match target {
                            rtk_proto::RelayTarget::Principal(id) => Some(*id),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default(),
            max_relay_depth: policy.relay.as_ref().map_or(0, |relay| relay.maximum_depth),
            reveal: match policy.reveal {
                rtk_secrets::policy::Reveal::Never => RevealPolicy::Never,
                rtk_secrets::policy::Reveal::Controller => RevealPolicy::Controller,
                rtk_secrets::policy::Reveal::HumanRecipient => RevealPolicy::HumanRecipient,
            },
        },
        uses,
        relays: relayed(panel)
            .map(|(to, at, transferred)| SecretRelay {
                to,
                at,
                transferred_uses: (policy.budget.mode != rtk_secrets::budget::BudgetMode::None)
                    .then_some(transferred),
                depth: policy.depth + 1,
            })
            .collect(),
        creation: panel.creation,
        importer: panel.importer,
        echoes,
        containment: guarantee("secrets-containment")?,
        opacity: opacity.into_iter().map(guarantee).collect::<Result<_>>()?,
        use_policy_and_pinning: guarantee("secrets-use-policy-and-destination-pinning")?,
        budget_guarantee: guarantee("secrets-budgets")?,
    })))
}
