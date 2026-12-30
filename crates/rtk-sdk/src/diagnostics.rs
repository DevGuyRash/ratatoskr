//! Authorized, metadata-only observations for local diagnostics (PRD §21.1).
use crate::{Endpoint, HistoryEntry, Result, SdkError};
use rtk_types::{Generation, MessageRef, Outcome, RequestId, WakeLevel};

#[derive(serde::Serialize)]
pub struct RoleObservation {
    pub name: String,
    pub version: Generation,
    pub binding_seq: Option<rtk_types::Seq>,
}

/// The authorized trace and request evidence as observed in the same replay (§21.1).
pub struct MessageExplanation {
    pub receipts: Vec<rtk_proto::Receipt>,
    pub report: rtk_explain::explain::ExplainReport,
    pub attempts: Vec<rtk_proto::Signed<rtk_proto::AttemptRecord>>,
    pub outcomes: Vec<rtk_proto::Signed<rtk_proto::OutcomeRecord>>,
    pub evidence_gap: bool,
}

pub struct MessageTrace {
    /// This sender's space-wide report history has a gap through this position.
    pub reports_missing_through: Option<u64>,
    pub sender_device: rtk_types::DeviceId,
    /// Rule the recipient elected to disclose, never an authorization.
    pub refusal_rule: Option<rtk_policy::RuleRef>,
    pub roles: Option<Vec<RoleObservation>>,
    pub entry: HistoryEntry,
    pub sequencer_generation: Generation,
    /// Authority generation. Zero when the position was never evaluated here.
    pub generation: Generation,
    pub policy_generation: Generation,
    pub requested: WakeLevel,
    pub granted: WakeLevel,
    /// Why the broker or a recipient reduced this principal's wake (§11.2).
    pub wake_outcome: Option<Outcome>,
    /// The broker's original reason, even when a recipient also reduced a grant.
    pub broker_wake_outcome: Option<Outcome>,
    pub received_at: rtk_types::Timestamp,
    pub burn: rtk_proto::HeaderBurnClass,
}

impl MessageTrace {
    /// Only a single role can be named by the legacy scalar field.
    pub fn role_version(&self) -> Option<Generation> {
        match self.roles.as_deref()? {
            [role] => Some(role.version),
            _ => None,
        }
    }
}

pub(crate) fn readable_message(
    ctx: &crate::endpoint::Ctx<'_>,
    reference: MessageRef,
) -> Result<crate::receive::MessageRecord> {
    let record = crate::space::load(ctx.tx, reference.space)?;
    if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
        return Err(Outcome::NotVisible.into());
    }
    crate::receive::message(ctx.tx, reference.space, reference.seq)?
        .filter(|held| held.reference() == reference)
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}

/// The principal of a device this one may be told about: its own, or one of a member of a space
/// it reads. Every other device answers `not-found`.
pub(crate) fn visible_device(
    ctx: &mut crate::endpoint::Ctx<'_>,
    device: rtk_types::DeviceId,
) -> Result<rtk_types::PrincipalId> {
    let me = ctx.principal()?;
    let principal =
        crate::facts::principal_of(ctx.tx, device)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if principal == me {
        return Ok(principal);
    }
    for (_, record) in ctx
        .tx
        .scan::<crate::space::SpaceRecord>(crate::store::kind::SPACE, &[])?
    {
        if record.policy.holds_at(me, "read", ctx.now)
            && crate::space::info(ctx, record.space)?
                .members
                .contains(&principal)
        {
            return Ok(principal);
        }
    }
    Err(Outcome::NotFound.into())
}

const ACTION: &str = "controller-space-action";

pub(crate) fn record_action(
    tx: &crate::store::Tx<'_>,
    action: &rtk_explain::explain::ControllerAction,
) -> Result<()> {
    tx.put(
        ACTION,
        &crate::store::seq_key(action.space, action.sequence),
        action,
    )
}

fn actions(tx: &crate::store::Tx<'_>) -> Result<Vec<rtk_explain::explain::ControllerAction>> {
    Ok(tx
        .scan(ACTION, &[])?
        .into_iter()
        .map(|(_, action)| action)
        .collect())
}

impl Endpoint {
    /// Local approvals and completed reveals attributable to controller signatures (§4.11).
    pub async fn controller_actions(&self) -> Result<Vec<rtk_explain::explain::ControllerAction>> {
        self.run(|ctx| actions(ctx.tx)).await
    }

    /// Compose an authorized metadata target from the same persisted facts execution uses.
    pub async fn explain_metadata(
        &self,
        target: rtk_explain::explain::Target,
    ) -> Result<rtk_explain::explain::ExplainReport> {
        if matches!(target, rtk_explain::explain::Target::Bound(_)) {
            return Self::preview_reads(self.metadata(target)).await;
        }
        self.metadata(target).await
    }

    async fn metadata(
        &self,
        target: rtk_explain::explain::Target,
    ) -> Result<rtk_explain::explain::ExplainReport> {
        self.run(move |ctx| {
            use crate::store::kind;
            use rtk_explain::explain::*;
            let me = ctx.principal()?;
            let mut trace = Trace::default();
            let item = match target {
                Target::Device(device) => {
                    let principal = visible_device(ctx, device)?;
                    let facts = crate::facts::load(ctx.tx, principal)?
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    let revoked_at = facts
                        .removals
                        .iter()
                        .find(|removal| removal.removal.statement.device == device)
                        .map(|removal| removal.removal.statement.removed_at);
                    let declared = match crate::receive::verdict(crate::facts::device_key(
                        ctx.tx,
                        ctx.now,
                        &ctx.inner.trust,
                        principal,
                        device,
                    ))? {
                        Ok(key) if revoked_at.is_none() => {
                            crate::space::declared_classes(ctx, principal, device, &key)?
                        }
                        _ => None,
                    };
                    let enforcement_scope = declared
                        .as_ref()
                        .filter(|d| d.enforcement == rtk_types::EnforcementClass::X1)
                        .map(|_| rtk_labels::platform::X1_SCOPE);
                    Item::Device(DeviceReport {
                        declared,
                        enforcement_scope,
                        events: crate::identity_journal::device_events(ctx, principal, device)?,
                        id: device,
                        principal,
                        revoked_at,
                    })
                }
                Target::Controller(principal) => {
                    if principal != me {
                        return Err(Outcome::NotFound.into());
                    }
                    let state = crate::identity_journal::settle(ctx)?;
                    let set = state
                        .controller_set
                        .clone()
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    let posture = crate::posture::current(
                        ctx.tx,
                        &ctx.inner.trust,
                        ctx.inner.device,
                        ctx.now,
                    )?;
                    let keys = set
                        .keys()
                        .iter()
                        .map(|key| {
                            let location = posture.as_ref().and_then(|posture| {
                                posture
                                    .controllers
                                    .iter()
                                    .find(|location| location.key == *key)
                            });
                            rtk_identity::ControllerKeyInfo {
                                key: key.clone(),
                                separation: location
                                    .map_or(rtk_types::ControllerSeparation::Cc3, |location| {
                                        location.separation
                                    }),
                                on_agent_host: location
                                    .is_none_or(|location| location.on_agent_host),
                            }
                        })
                        .collect::<Vec<_>>();
                    let mut report = ControllerReport::new(principal, &set, &keys)
                        .map_err(|error| SdkError::Outcome(error.0))?;
                    report.pending = state
                        .pending()
                        .filter_map(|record| match &record.state {
                            rtk_identity::StatementState::Pending(change) => Some(change.clone()),
                            _ => None,
                        })
                        .collect();
                    report.vetoes = state
                        .statements
                        .iter()
                        .filter(|record| {
                            matches!(
                                record.state,
                                rtk_identity::StatementState::Vetoed
                                    | rtk_identity::StatementState::Deadlocked
                            )
                        })
                        .map(|record| crate::identity_journal::proposal_id(&record.digest))
                        .collect();
                    report.actions = actions(ctx.tx)?;
                    report.suspect_actions =
                        crate::identity_bindings::suspect_actions(ctx, &state, None)?;
                    Item::Controller(report)
                }
                Target::Key(id) => {
                    let set = crate::identity_journal::current_controller_set(ctx)?;
                    if !set
                        .keys()
                        .iter()
                        .any(|key| key.id().is_ok_and(|key| key == id))
                    {
                        return Err(Outcome::NotFound.into());
                    }
                    Item::Key(KeyReport::native(
                        id,
                        vec![rtk_proto::BindingRole::Controller],
                        None,
                    ))
                }
                Target::JoinRequest(id) => {
                    Item::JoinRequest(crate::join_flow::explain_request(ctx, id)?)
                }
                Target::Consent(principal) => {
                    // Membership can have ended in every space. The caller can still
                    // ask about their own duties without learning a former peer's rules.
                    let mut selected = if principal == me {
                        Some(Item::Consent(rtk_explain::consent::ConsentView::evaluate(
                            me,
                            None,
                            ctx.now,
                            rtk_proto::ConsentAction::Contact,
                            &Default::default(),
                            ctx.identity()?.credential.statement.kind,
                        )))
                    } else {
                        None
                    };
                    for (_, record) in ctx.tx.scan::<crate::space::SpaceRecord>(kind::SPACE, &[])? {
                        if !record.policy.holds_at(me, "read", ctx.now)
                            || !crate::space::info(ctx, record.space)?
                                .members
                                .contains(&principal)
                        {
                            continue;
                        }
                        let rules = crate::consent::published_rules(ctx, record.space, principal)?;
                        let facts = crate::facts::load(ctx.tx, principal)?
                            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                        let mut world = crate::consent::world(ctx, &record, me, None)?;
                        world.sender_roles = crate::consent::roles_for(
                            ctx,
                            me,
                            rules.as_ref().and_then(|r| r.manifest()),
                        )?;
                        let view = rtk_explain::consent::ConsentView::evaluate(
                            principal,
                            rules.as_ref(),
                            ctx.now,
                            rtk_proto::ConsentAction::Contact,
                            &world,
                            facts.credential.statement.kind,
                        );
                        if let Some(denial) = Denial::from_consent(&view) {
                            trace.denials.push(denial);
                        }
                        selected = Some(Item::Consent(view));
                        if rules.is_some() {
                            break;
                        }
                    }
                    selected.ok_or(SdkError::Outcome(Outcome::NotFound))?
                }
                Target::Disclosure(id) => {
                    let mut found = None;
                    for (_, intent) in ctx
                        .tx
                        .scan::<rtk_proto::Signed<rtk_proto::DisclosureIntent>>(
                            "disclosure-intent",
                            &[],
                        )?
                    {
                        intent
                            .verify(
                                &crate::receive::verdict(crate::evidence::historical_signer(
                                    ctx,
                                    intent.statement.actor,
                                    &intent,
                                ))?
                                .map_err(|_| crate::store::corrupt("disclosure signer"))?,
                            )
                            .map_err(|_| crate::store::corrupt("disclosure intent"))?;
                        if intent.statement.ledger_id != id {
                            continue;
                        }
                        if !crate::ledger_retention::access(ctx, &intent.statement)?.permits() {
                            continue;
                        }
                        let outcome: Option<rtk_proto::Signed<rtk_proto::OutcomeRecord>> =
                            ctx.tx.get(
                                crate::evidence::OUTCOME,
                                &crate::evidence::outcome_key(
                                    intent.statement.space,
                                    intent.statement.attempt_id,
                                ),
                            )?;
                        if let Some(outcome) = &outcome {
                            outcome
                                .verify(
                                    &crate::evidence::historical_signer(
                                        ctx,
                                        outcome.statement.executor,
                                        outcome,
                                    )
                                    .map_err(|_| {
                                        crate::store::corrupt("disclosure outcome signer")
                                    })?,
                                )
                                .map_err(|_| crate::store::corrupt("disclosure outcome"))?;
                        }
                        let state = match outcome.as_ref().map(|record| record.statement.status) {
                            Some(rtk_proto::OutcomeStatus::Done) => {
                                rtk_proto::DisclosureState::Acknowledged
                            }
                            Some(rtk_proto::OutcomeStatus::FailedDefinite) => {
                                rtk_proto::DisclosureState::Rejected
                            }
                            _ => rtk_proto::DisclosureState::Possible,
                        };
                        found = Some(Item::Disclosure(DisclosureReport {
                            intent: intent.statement,
                            state,
                            destination: rtk_labels::DetailView::Reduced,
                            revoked_at: None,
                        }));
                    }
                    found.ok_or(SdkError::Outcome(Outcome::NotFound))?
                }
                Target::Bound(parameter) => {
                    let mut report = BoundReport::evaluate(
                        parameter,
                        &rtk_labels::Bounds::ok(),
                        &Default::default(),
                    );
                    for record in crate::space::all(ctx.tx)? {
                        if !record.policy.holds_at(me, "read", ctx.now) {
                            continue;
                        }
                        let local = crate::security_answers::checked_conditions(ctx, record.space)?;
                        report.observations.insert(
                            record.space,
                            parameter.and_then(|p| local.parameters.get(&p).copied()),
                        );
                        let states = report.by_space.entry(record.space).or_default();
                        for entry in rtk_labels::guarantees::catalog()
                            .filter(|e| parameter.is_none_or(|p| e.bounds.contains(&p)))
                        {
                            let mut view = local
                                .view_for_bound(entry.id, None, parameter)
                                .map_err(|e| {
                                    SdkError::Outcome(rtk_types::HasOutcome::outcome(&e))
                                })?;
                            states.insert(entry.id.into(), view.states());
                            if view.failed_bound().is_some_and(|failed| {
                                parameter.is_none_or(|requested| failed == requested)
                            }) {
                                if let Some(reason) = &mut view.unavailable {
                                    reason.reason = format!("{}: {}", record.space, reason.reason);
                                }
                                report.guarantees.push(Ok(view));
                            }
                        }
                    }
                    Item::Bound(report)
                }
                _ => return Err(Outcome::Malformed.into()),
            };
            let snapshot = rtk_explain::SnapshotId(rtk_crypto::sha256(&rtk_codec::to_vec(&(
                ctx.inner.device,
                &crate::facts::marks(ctx.tx)?,
            ))?));
            assemble(snapshot, ctx.now, Visibility::Object, &item, &trace)
                .map_err(|error| SdkError::Outcome(error.0))
        })
        .await
    }

    /// Retained broker tombstones include the verified burn authorization, never content.
    pub async fn message_tombstones(
        &self,
        reference: MessageRef,
    ) -> Result<Vec<rtk_proto::Signed<rtk_proto::Tombstone>>> {
        self.message_trace(reference).await?;
        self.run(move |ctx| {
            let tombstone: Option<rtk_proto::Signed<rtk_proto::Tombstone>> = ctx.tx.get(
                "burn-tombstone",
                &crate::store::seq_key(reference.space, reference.seq),
            )?;
            if let Some(tombstone) = &tombstone {
                tombstone
                    .verify(&crate::sequencer::key(ctx, reference.space)?)
                    .map_err(|_| crate::store::corrupt("burn tombstone"))?;
            }
            Ok(tombstone
                .filter(|tombstone| {
                    tombstone
                        .statement
                        .signed_header
                        .digest()
                        .is_ok_and(|digest| digest == reference.header_digest)
                })
                .into_iter()
                .collect())
        })
        .await
    }

    pub async fn request_diagnostic_policy(
        &self,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<(
        Option<rtk_types::E3Stance>,
        Option<crate::BudgetReservation>,
    )> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let held = crate::request::require(ctx.tx, space, request)?;
            let descriptor = ctx.inner.registry.resolve(&held.op);
            let budget = crate::budget::proof(ctx, &held.header, &held.annotation, held.deadline)?;
            Ok((
                (descriptor.effect_class == rtk_types::EffectClass::E3)
                    .then_some(descriptor.e3_stance),
                budget,
            ))
        })
        .await
    }

    /// The generation of this device's existing live claim. An API retry must reuse the
    /// claim instead of acquiring the same fencing generation a second time.
    pub async fn owned_claim_generation(
        &self,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<Option<Generation>> {
        self.run(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            match held.claim {
                None => Ok(None),
                Some(claim)
                    if claim.device == ctx.inner.device
                        && claim.principal == ctx.principal()?
                        && claim.expires() > ctx.now =>
                {
                    Ok(Some(claim.generation))
                }
                Some(_) => Err(Outcome::Fenced.into()),
            }
        })
        .await
    }
    /// A trace opens no body and never consumes view-once state. The current read right
    /// still applies, including to observations retained after a burn or removal.
    pub async fn message_trace(&self, reference: MessageRef) -> Result<MessageTrace> {
        self.run(move |ctx| {
            let held = readable_message(ctx, reference).map_err(|error| match error {
                SdkError::Outcome(Outcome::NotVisible) => SdkError::Outcome(Outcome::NotFound),
                other => other,
            })?;
            let own = held.header.statement.sender_device == ctx.inner.device;
            let roles = held
                .roles
                .as_ref()
                .map(|roles| {
                    roles
                        .iter()
                        .map(|(name, version)| {
                            Ok(RoleObservation {
                                name: name.clone(),
                                version: *version,
                                binding_seq: crate::governance::binding_seq(
                                    ctx.tx,
                                    reference.space,
                                    name,
                                    *version,
                                )?,
                            })
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?;
            let trace = MessageTrace {
                reports_missing_through: if own {
                    ctx.tx
                        .get(crate::client::REPORT_GAP, reference.space.as_bytes())?
                } else {
                    None
                },
                sender_device: held.header.statement.sender_device,
                refusal_rule: if own {
                    crate::request::published_rule(ctx, reference)?
                } else {
                    crate::request::disclosure(
                        ctx.tx,
                        &crate::store::seq_key(reference.space, reference.seq),
                    )?
                    .map(|(rule, _)| rule)
                },
                roles,
                broker_wake_outcome: if own {
                    ctx.tx.get(
                        crate::outbox::WAKE_OUTCOME,
                        &held.header.statement.idempotency_key.0,
                    )?
                } else {
                    None
                },
                wake_outcome: if own {
                    crate::outbox::wake_outcome(
                        ctx.tx,
                        crate::OutboxId(held.header.statement.idempotency_key.0),
                    )?
                } else {
                    None
                },
                burn: held.header.statement.burn_class.clone(),
                received_at: held.received_at,
                sequencer_generation: held.annotation.statement.generation,
                generation: held.authority_generation.unwrap_or(Generation(0)),
                policy_generation: held.header.statement.policy_generation,
                requested: held.header.statement.wake_requested,
                granted: crate::outbox::effective_wake(ctx.tx, &held.annotation.statement)?,
                entry: crate::receive::HistoryEntry::of(
                    ctx.tx,
                    held,
                    crate::space::find(ctx.tx, reference.space)?.as_ref(),
                )?,
            };
            Ok(trace)
        })
        .await
    }

    /// Assemble the common trace through the tier-1 diagnostic composer, without opening
    /// content or changing dispatch, claims, budgets, authority, or view-once state.
    pub async fn explain_message(
        &self,
        reference: MessageRef,
        wake: bool,
        request: Option<RequestId>,
    ) -> Result<rtk_explain::explain::ExplainReport> {
        Ok(self
            .diagnose_message(reference, wake, request, None)
            .await?
            .report)
    }

    /// With a live client, verify the journal and evaluate it only in a transaction
    /// that always rolls back. Without one, report the local observations alone.
    pub async fn diagnose_message(
        &self,
        reference: MessageRef,
        wake: bool,
        request: Option<RequestId>,
        client: Option<&crate::BrokerClient>,
    ) -> Result<MessageExplanation> {
        Self::preview_reads(self.diagnose(reference, wake, request, client)).await
    }

    async fn diagnose(
        &self,
        reference: MessageRef,
        wake: bool,
        request: Option<RequestId>,
        client: Option<&crate::BrokerClient>,
    ) -> Result<MessageExplanation> {
        let observed = self.message_trace(reference).await?;
        let mut trace = rtk_explain::explain::Trace {
            authority_generation: (observed.generation.0 != 0).then_some(observed.generation),
            role_version: observed.role_version(),
            lifecycle: vec![rtk_explain::explain::LifecycleEvent {
                stage: rtk_explain::explain::Stage::Sequenced,
                at: observed.entry.at,
                outcome: None,
            }],
            ..Default::default()
        };
        if matches!(
            observed.entry.status,
            crate::HistoryStatus::Own | crate::HistoryStatus::Validated
        ) {
            trace.lifecycle.push(rtk_explain::explain::LifecycleEvent {
                stage: if observed.entry.status == crate::HistoryStatus::Own {
                    rtk_explain::explain::Stage::Accepted
                } else {
                    rtk_explain::explain::Stage::Validated
                },
                at: observed.received_at,
                outcome: None,
            });
        }
        let receipts = self.receipts(reference).await?;
        for receipt in &receipts {
            for (_, outcome) in receipt.expiry() {
                trace
                    .denials
                    .push(rtk_explain::explain::Denial::Outcome(outcome.clone()));
            }
            trace.lifecycle.push(rtk_explain::explain::LifecycleEvent {
                stage: match receipt.kind() {
                    rtk_proto::ReceiptKind::DeliveredToEndpoint => {
                        rtk_explain::explain::Stage::Delivered
                    }
                    rtk_proto::ReceiptKind::Validated => rtk_explain::explain::Stage::Validated,
                    rtk_proto::ReceiptKind::DispatchAttempted => {
                        rtk_explain::explain::Stage::Dispatched
                    }
                    rtk_proto::ReceiptKind::InjectedIntoContext => {
                        rtk_explain::explain::Stage::Injected
                    }
                    rtk_proto::ReceiptKind::AcknowledgedByAgent
                    | rtk_proto::ReceiptKind::AcknowledgedByEndpoint => {
                        rtk_explain::explain::Stage::Acknowledged
                    }
                    _ => continue,
                },
                at: receipt.observed_at(),
                outcome: None,
            });
        }
        if let crate::HistoryStatus::Denied(outcome) = &observed.entry.status {
            trace
                .denials
                .push(rtk_explain::explain::Denial::Outcome(outcome.clone()));
        }
        if observed.entry.status == crate::HistoryStatus::Burned {
            trace
                .denials
                .push(rtk_explain::explain::Denial::Outcome(Outcome::TargetBurned));
        }
        let replay = match client {
            Some(client) => Some(client.diagnostic_replay(reference.space).await?),
            None => None,
        };
        let (item, attempts, outcomes, evidence_gap) = self
            .simulate_evidence(move |ctx| {
                readable_message(ctx, reference)?;
                if let Some(replay) = replay {
                    replay.apply(ctx, reference.space)?;
                }
                let mut attempts = Vec::new();
                let mut outcomes = Vec::new();
                let mut evidence_gap = false;
                let item = if let Some(request) = request {
                    let held = crate::request::require(ctx.tx, reference.space, request)?;
                    if held.message() != reference {
                        return Err(Outcome::TargetMismatch.into());
                    }
                    let mut report = crate::effect::execution_summary(ctx, &held)?;
                    let snapshot = crate::ops::snapshot(ctx, held, false)?;
                    report.state = snapshot.state;
                    report.final_outcome = report
                        .final_outcome
                        .or(snapshot.outcome.filter(|o| *o != Outcome::DurablyQueued));
                    attempts =
                        crate::EffectRunner::attempt_records_in(ctx, reference.space, request)?;
                    outcomes = crate::EffectRunner::outcome_records_in(
                        ctx,
                        reference.space,
                        request,
                        &attempts,
                    )?;
                    evidence_gap =
                        crate::Endpoint::effect_inbox_in(ctx, Some(reference.space), false)?
                            .effects
                            .iter()
                            .any(|effect| effect.request == request && effect.evidence_gap);
                    rtk_explain::explain::Item::Request(report)
                } else if wake {
                    rtk_explain::explain::Item::Wake(rtk_explain::explain::WakeReport {
                        message: reference,
                    })
                } else {
                    rtk_explain::explain::Item::Message(rtk_explain::explain::MessageReport {
                        disclosures: crate::Endpoint::message_disclosures_in(ctx, reference)?,
                        message: reference,
                        kind: observed.entry.kind,
                        burn: observed.burn,
                    })
                };
                Ok((item, attempts, outcomes, evidence_gap))
            })
            .await?;
        let report = rtk_explain::explain::assemble(
            rtk_explain::SnapshotId(rtk_crypto::sha256(&rtk_codec::to_vec(&(
                reference,
                observed.generation,
                observed.policy_generation,
            ))?)),
            self.now(),
            rtk_explain::explain::Visibility::Object,
            &item,
            &trace,
        )
        .map_err(|error| SdkError::from(error.0))?;
        Ok(MessageExplanation {
            receipts,
            report,
            attempts,
            outcomes,
            evidence_gap,
        })
    }

    /// Resolve a request only among locally held, readable records. An ID reused in more
    /// than one space is ambiguous, so a diagnostic never silently selects one of them.
    pub async fn request_trace_message(&self, request: RequestId) -> Result<MessageRef> {
        self.request_trace_snapshot(request)
            .await?
            .message
            .ok_or(Outcome::NotFound.into())
    }

    /// Resolve an explanation even before an acknowledgment arrives (§6.5).
    pub async fn request_trace_snapshot(
        &self,
        request: RequestId,
    ) -> Result<crate::RequestSnapshot> {
        self.run(move |ctx| {
            let mut found = None;
            for record in crate::space::all(ctx.tx)? {
                if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                    continue;
                }
                let status = match crate::request::load(ctx.tx, record.space, request)? {
                    Some(held) => Some(crate::ops::snapshot(ctx, held, false)?),
                    None => crate::ops::queued_request(ctx, record.space, request)?,
                };
                if let Some(status) = status
                    && found.replace(status).is_some()
                {
                    return Err(Outcome::TargetMismatch.into());
                }
            }
            found.ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
}

/// Authorized control metadata, opened without consuming view-once state.
pub type ControlObservation = (
    MessageRef,
    rtk_types::PrincipalId,
    rtk_types::DeviceId,
    Vec<u8>,
);
impl Endpoint {
    pub async fn diagnostic_controls(&self, name: String) -> Result<Vec<ControlObservation>> {
        self.run(move |ctx| {
            let me = ctx.principal()?;
            let mut result = Vec::new();
            for (_, record) in ctx
                .tx
                .scan::<crate::space::SpaceRecord>(crate::store::kind::SPACE, &[])?
            {
                if !record.policy.holds_at(me, "read", ctx.now) {
                    continue;
                }
                for (_, held) in ctx.tx.scan::<crate::receive::MessageRecord>(
                    crate::store::kind::MESSAGE,
                    record.space.as_bytes(),
                )? {
                    if held.header.statement.kind != rtk_types::Kind::Control
                        || !matches!(
                            held.status,
                            crate::receive::MessageStatus::Validated
                                | crate::receive::MessageStatus::Own
                        )
                    {
                        continue;
                    }
                    // A control whose content was burned is not observed; one this endpoint lost is
                    // a fault of its storage, which the observation does not hide.
                    let Ok(body) =
                        crate::receive::verdict(crate::receive::held_body(ctx.tx, &held))?
                    else {
                        continue;
                    };
                    if let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: observed,
                        body,
                    }) = body.payload
                        && observed == name
                    {
                        result.push((
                            held.reference(),
                            held.sender,
                            held.header.statement.sender_device,
                            body,
                        ));
                    }
                }
            }
            Ok(result)
        })
        .await
    }
}

impl Endpoint {
    pub async fn request_budget_settlement(
        &self,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<Option<(String, rtk_broker::budget::Settlement)>> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let notice: Option<rtk_broker::wire::NoticeDeliver> = ctx
                .tx
                .get("budget-settlement", &crate::request::key(space, request))?;
            let Some(notice) = notice else {
                return Ok(None);
            };
            let damaged = || crate::store::corrupt("budget settlement notice");
            let annotation = notice
                .annotation
                .verify(&crate::sequencer::key(ctx, space)?)
                .map_err(|_| damaged())?;
            if annotation.space != space
                || annotation.header_digest != notice.notice.digest().map_err(|_| damaged())?
            {
                return Err(crate::store::corrupt("budget settlement notice"));
            }
            match notice.notice {
                rtk_broker::wire::Notice::BudgetSettled {
                    request: held,
                    ledger,
                    settlement,
                } if held == request => Ok(Some((ledger, settlement))),
                _ => Err(crate::store::corrupt("budget settlement notice")),
            }
        })
        .await
    }
}

/// Request ancestry retained after content erasure, in parent-to-child order.
pub type RequestLineage = (
    RequestId,
    rtk_types::PrincipalId,
    Option<Generation>,
    Generation,
    Option<Vec<(String, Generation)>>,
);
impl Endpoint {
    pub async fn request_diagnostic_lineage(
        &self,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<Vec<RequestLineage>> {
        self.run(move |ctx| {
            let policy = crate::space::load(ctx.tx, space)?;
            if !policy.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let mut held = crate::request::require(ctx.tx, space, request)?;
            let mut ancestors = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            while let Some(parent) = held
                .annotation
                .statement
                .local_parent(&held.header.statement)
            {
                if !seen.insert(parent) || seen.len() > 64 {
                    return Err(Outcome::TargetMismatch.into());
                }
                held = crate::request::require(ctx.tx, space, parent)?;
                let row = crate::receive::message(ctx.tx, space, held.annotation.statement.seq)?;
                let generation = row
                    .as_ref()
                    .and_then(|r| r.authority_generation)
                    .unwrap_or(Generation(0));
                let roles = row.and_then(|r| r.roles);
                let single = match roles.as_deref() {
                    Some([(_, version)]) => Some(*version),
                    _ => None,
                };
                ancestors.push((parent, held.requester, single, generation, roles));
            }
            ancestors.reverse();
            Ok(ancestors)
        })
        .await
    }
    /// Controller-authorized role-binding records retained for this endpoint's own key (§4.11, §21.1).
    pub async fn controller_key_bindings(
        &self,
        key: rtk_proto::ControllerKeyId,
    ) -> Result<Vec<rtk_proto::RoleBinding>> {
        self.run(move |ctx| {
            if !crate::governance::current_controller_set(ctx)?
                .keys()
                .iter()
                .any(|material| material.id().is_ok_and(|id| id == key))
            {
                return Err(Outcome::NotFound.into());
            }
            let mut bindings = Vec::new();
            let state = crate::identity_journal::settle(ctx)?;
            for record in state.statements {
                if let rtk_proto::ControllerStatementBody::RoleBinding(binding) =
                    record.statement.statement.body
                    && binding.key.id()? == key
                {
                    bindings.push(binding);
                }
            }
            Ok(bindings)
        })
        .await
    }
    /// The controller-key vetoes in this principal's identity journal.
    pub async fn controller_veto_records(
        &self,
    ) -> Result<Vec<rtk_proto::SignedControllerStatement>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .scan::<crate::identity_journal::IdentityNotice>(
                    crate::store::kind::IDENTITY_JOURNAL,
                    ctx.principal()?.as_bytes(),
                )?
                .into_iter()
                .filter_map(|(_, notice)| match notice.event {
                    rtk_proto::AuthorityEvent::ControllerVeto(statement) => Some(statement),
                    _ => None,
                })
                .collect())
        })
        .await
    }
}

impl Endpoint {
    /// PRD §4.11: current external-role metadata must be included at the same fresh witnessed
    /// head as this principal's device. Missing or stale evidence never establishes a live role.
    pub async fn key_binding_kt_is_live(&self, key: rtk_proto::ControllerKeyId) -> Result<bool> {
        self.run(move|ctx|{
            use rtk_types::HasOutcome;
            let principal=ctx.principal()?;
            let facts=crate::facts::load(ctx.tx,principal)?.ok_or(SdkError::from(Outcome::NotAdmitted))?;
            match facts.kt_evidence(ctx.tx,ctx.inner.device,&ctx.inner.trust.kt,&ctx.inner.trust,ctx.now,rtk_types::defaults::KT_MAX_STALENESS) {
                Ok(_)=>{},
                Err(error) if matches!(error.outcome(),Outcome::PolicyInputStale|Outcome::NotAdmitted)=>return Ok(false),
                Err(error)=>return Err(error),
            }
            let certificate=ctx.identity()?.certificate.statement;
            let Some(proof)=facts.kt.iter().filter(|p|p.lookup.entry.devices.contains(&certificate)).max_by_key(|p|p.lookup.head.size)else{return Ok(false);};
            Ok(proof.lookup.entry.attributes.iter().any(|attribute|matches!(attribute,
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.role != rtk_proto::BindingRole::IdentityAttestation.kt_name()
                        && binding.key_fingerprint.as_slice()==key.as_bytes()
                        && rtk_kt::verify_role_binding(binding,proof.lookup.head.size,ctx.now).is_ok())))
        }).await
    }
}
