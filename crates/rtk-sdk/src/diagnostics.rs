//! Authorized, metadata-only observations for local diagnostics (PRD §21.1).
use crate::{Endpoint, HistoryEntry, Result, SdkError};
use rtk_types::{Generation, MessageRef, Outcome, RequestId, WakeLevel};

pub struct MessageTrace {
    pub entry: HistoryEntry,
    pub generation: Generation,
    pub policy_generation: Generation,
    pub requested: WakeLevel,
    pub granted: WakeLevel,
    pub received_at: rtk_types::Timestamp,
    pub burn: rtk_proto::HeaderBurnClass,
}

impl Endpoint {
    /// Compose an authorized metadata target from the same persisted facts execution uses.
    pub async fn explain_metadata(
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
                    let principal = crate::facts::principal_of(ctx.tx, device)?
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    let facts = crate::facts::load(ctx.tx, principal)?
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    let mut shared = false;
                    for (_, record) in ctx.tx.scan::<crate::space::SpaceRecord>(kind::SPACE, &[])? {
                        if record.policy.holds(me, "read")
                            && crate::space::info(ctx, record.space)?
                                .members
                                .contains(&principal)
                        {
                            shared = true;
                            break;
                        }
                    }
                    if principal != me && !shared {
                        return Err(Outcome::NotFound.into());
                    }
                    let revoked_at = facts
                        .removals
                        .iter()
                        .find(|removal| removal.removal.statement.device == device)
                        .map(|removal| removal.removal.statement.removed_at);
                    Item::Device(DeviceReport {
                        id: device,
                        principal,
                        revoked_at,
                    })
                }
                Target::Controller(principal) => {
                    if principal != me {
                        return Err(Outcome::NotFound.into());
                    }
                    let set: rtk_proto::ControllerSet = ctx
                        .tx
                        .get(kind::CONTROLLER, b"current")?
                        .or(ctx.identity()?.credential.statement.controller_set)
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
                    report.pending = ctx
                        .tx
                        .scan::<rtk_identity::PendingChange>(kind::CONTROLLER_PENDING, &[])?
                        .into_iter()
                        .map(|(_, change)| change)
                        .collect();
                    for (_, statement) in ctx.tx.scan::<rtk_proto::SignedControllerStatement>(
                        kind::CONTROLLER_STATEMENT,
                        &[],
                    )? {
                        if let rtk_proto::ControllerStatementBody::Veto { change } =
                            statement.statement.body
                        {
                            report.vetoes.push(rtk_types::ProposalId::from_bytes(
                                crate::store::exact(&change[..16], "controller veto")?,
                            ));
                        }
                    }
                    Item::Controller(report)
                }
                Target::Key(id) => {
                    let set: rtk_proto::ControllerSet = ctx
                        .tx
                        .get(kind::CONTROLLER, b"current")?
                        .or(ctx.identity()?.credential.statement.controller_set)
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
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
                    let mut selected = None;
                    for (_, record) in ctx.tx.scan::<crate::space::SpaceRecord>(kind::SPACE, &[])? {
                        if !record.policy.holds(me, "read")
                            || !crate::space::info(ctx, record.space)?
                                .members
                                .contains(&principal)
                        {
                            continue;
                        }
                        let rules = crate::consent::published_rules(ctx, record.space, principal)?;
                        let facts = crate::facts::load(ctx.tx, principal)?
                            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                        let world = crate::consent::world(ctx, &record, me, None)?;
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
                                &crate::receive::verdict(crate::evidence::historical_key(
                                    ctx,
                                    intent.statement.actor,
                                ))?
                                .map_err(|_| crate::store::corrupt("disclosure signer"))?,
                            )
                            .map_err(|_| crate::store::corrupt("disclosure intent"))?;
                        if intent.statement.ledger_id != id {
                            continue;
                        }
                        let record = crate::space::load(ctx.tx, intent.statement.space)?;
                        if !record.policy.holds(me, "read")
                            && !record.policy.holds(me, "inspect:disclosure")
                        {
                            return Err(Outcome::NotFound.into());
                        }
                        let outcome: Option<rtk_proto::Signed<rtk_proto::OutcomeRecord>> =
                            ctx.tx.get(
                                crate::evidence::OUTCOME,
                                &crate::evidence::outcome_key(
                                    record.space,
                                    intent.statement.attempt_id,
                                ),
                            )?;
                        if let Some(outcome) = &outcome {
                            outcome
                                .verify(
                                    &crate::evidence::historical_key(
                                        ctx,
                                        outcome.statement.executor,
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
                Target::Bound(parameter) => Item::Bound(BoundReport::evaluate(
                    parameter,
                    &rtk_labels::Bounds::ok(),
                    &Default::default(),
                )),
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
                    .verify(&ctx.inner.trust.broker)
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
            if !record.policy.holds(ctx.principal()?, "read") {
                return Err(Outcome::NotVisible.into());
            }
            let held = crate::request::require(ctx.tx, space, request)?;
            let descriptor = ctx.inner.registry.resolve(&held.op);
            let budget: Option<rtk_proto::Signed<crate::BudgetReservation>> = ctx
                .tx
                .get("budget-reservation", &crate::request::key(space, request))?;
            if let Some(budget) = &budget {
                budget
                    .verify(&ctx.inner.trust.broker)
                    .map_err(|_| crate::store::corrupt("budget reservation"))?;
            }
            Ok((
                (descriptor.effect_class == rtk_types::EffectClass::E3)
                    .then_some(descriptor.e3_stance),
                budget.map(|record| record.statement),
            ))
        })
        .await
    }

    /// Verify listings against authenticated owner/device state before exposing any card.
    /// Unresolved owners require an authenticated KT/device-set lookup by the transport.
    pub async fn verify_directory_cards(
        &self,
        cards: Vec<rtk_proto::Signed<rtk_proto::Card>>,
    ) -> Result<Vec<rtk_proto::Card>> {
        self.run(move |ctx| {
            let mut verified = Vec::new();
            for card in cards {
                let value = &card.statement;
                if value.version == 0 || value.issued_at > ctx.now {
                    continue;
                }
                match value.subject {
                    rtk_proto::CardSubject::Principal(principal) if principal != value.owner => {
                        continue;
                    }
                    rtk_proto::CardSubject::Space(space) => {
                        let Ok(record) = crate::space::load(ctx.tx, space) else {
                            return Err(Outcome::TargetUnavailable.into());
                        };
                        if record.policy.creator != value.owner
                            || record.policy.policy.discoverability
                                != rtk_types::Discoverability::Listed
                        {
                            continue;
                        }
                    }
                    _ => {}
                }
                let owner = crate::facts::load(ctx.tx, value.owner)?
                    .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?;
                if owner.credential.statement.expiry <= ctx.now {
                    continue;
                }
                let devices = owner.device_set_with_trust(ctx.now, &ctx.inner.trust)?;
                let mut valid = false;
                for entry in &owner.chain {
                    let certificate = &entry.certificate.statement;
                    if certificate.issued_at <= value.issued_at
                        && devices
                            .device(certificate.device)
                            .is_some_and(|device| device.is_active())
                        && card.verify(&certificate.device_key).is_ok()
                    {
                        valid = true;
                        break;
                    }
                }
                if !valid {
                    continue;
                }
                let key = rtk_codec::to_vec(&value.subject)?;
                let digest = rtk_crypto::sha256(&rtk_codec::to_vec(value)?);
                if let Some((version, old)) = ctx
                    .tx
                    .get::<(u64, [u8; 32])>("directory-card-version", &key)?
                    && (value.version < version || (value.version == version && old != digest))
                {
                    continue;
                }
                ctx.tx
                    .put("directory-card-version", &key, &(value.version, digest))?;
                verified.push(card.statement);
            }
            Ok(verified)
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
                        && claim.at.saturating_add(crate::effect::CLAIM_LEASE) > ctx.now =>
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
            let record = crate::space::load(ctx.tx, reference.space)?;
            if !record.policy.holds(ctx.principal()?, "read") {
                return Err(Outcome::NotVisible.into());
            }
            let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
                .filter(|held| held.reference() == reference)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let trace = MessageTrace {
                burn: held.header.statement.burn_class.clone(),
                received_at: held.received_at,
                generation: held.annotation.statement.generation,
                policy_generation: held.header.statement.policy_generation,
                requested: held.header.statement.wake_requested,
                granted: held.annotation.statement.wake_granted,
                entry: crate::receive::HistoryEntry::of(held),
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
        let observed = self.message_trace(reference).await?;
        let mut trace = rtk_explain::explain::Trace {
            authority_generation: Some(observed.generation),
            role_version: Some(observed.policy_generation),
            lifecycle: vec![rtk_explain::explain::LifecycleEvent {
                stage: rtk_explain::explain::Stage::Sequenced,
                at: observed.entry.at,
                outcome: None,
            }],
            ..Default::default()
        };
        if observed.received_at != observed.entry.at
            && matches!(
                observed.entry.status,
                crate::HistoryStatus::Own | crate::HistoryStatus::Validated
            )
        {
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
        let item = if let Some(request) = request {
            let held = self
                .run(move |ctx| crate::request::require(ctx.tx, reference.space, request))
                .await?;
            rtk_explain::explain::Item::Request(rtk_explain::explain::RequestReport {
                id: request,
                state: if held.result.is_some() {
                    rtk_delivery::RequestState::OperationallyClosed
                } else {
                    rtk_delivery::RequestState::Submitted
                },
                final_outcome: held.result.and_then(|(status, _)| match status {
                    rtk_proto::ResultStatus::Failed(outcome) => Some(outcome),
                    rtk_proto::ResultStatus::Completed => None,
                }),
            })
        } else if wake {
            rtk_explain::explain::Item::Wake(rtk_explain::explain::WakeReport {
                message: reference,
            })
        } else {
            rtk_explain::explain::Item::Message(rtk_explain::explain::MessageReport {
                message: reference,
                kind: observed.entry.kind,
                burn: observed.burn,
            })
        };
        rtk_explain::explain::assemble(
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
        .map_err(|error| error.0.into())
    }

    /// Resolve a request only among locally held, readable records. An ID reused in more
    /// than one space is ambiguous, so a diagnostic never silently selects one of them.
    pub async fn request_trace_message(&self, request: RequestId) -> Result<MessageRef> {
        self.run(move |ctx| {
            let mut found = None;
            for (_, held) in ctx
                .tx
                .scan::<crate::request::RequestRecord>(crate::store::kind::REQUEST, &[])?
            {
                if held.request_id() != request {
                    continue;
                }
                let record = crate::space::load(ctx.tx, held.space)?;
                if !record.policy.holds(ctx.principal()?, "read") {
                    continue;
                }
                if found.is_some() {
                    return Err(Outcome::TargetMismatch.into());
                }
                found = Some(held.message());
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
                if !record.policy.holds(me, "read") {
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
            if !record.policy.holds(ctx.principal()?, "read") {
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
                .verify(&ctx.inner.trust.broker)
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
pub type RequestLineage = (RequestId, rtk_types::PrincipalId, Generation, Generation);
impl Endpoint {
    pub async fn request_diagnostic_lineage(
        &self,
        space: rtk_types::SpaceId,
        request: RequestId,
    ) -> Result<Vec<RequestLineage>> {
        self.run(move |ctx| {
            let policy = crate::space::load(ctx.tx, space)?;
            if !policy.policy.holds(ctx.principal()?, "read") {
                return Err(Outcome::NotVisible.into());
            }
            let mut held = crate::request::require(ctx.tx, space, request)?;
            let mut ancestors = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            while let Some(parent) = held.header.statement.parent_request {
                if !seen.insert(parent) || seen.len() > 64 {
                    return Err(Outcome::TargetMismatch.into());
                }
                held = crate::request::require(ctx.tx, space, parent)?;
                ancestors.push((
                    parent,
                    held.requester,
                    held.header.statement.policy_generation,
                    held.annotation.statement.generation,
                ));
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
            for (_, record) in ctx.tx.scan::<rtk_proto::SignedControllerStatement>(
                crate::store::kind::CONTROLLER_STATEMENT,
                &[],
            )? {
                if record.statement.principal == ctx.principal()?
                    && let rtk_proto::ControllerStatementBody::RoleBinding(binding) =
                        record.statement.body
                    && binding.key.id()? == key
                {
                    bindings.push(binding);
                }
            }
            Ok(bindings)
        })
        .await
    }
    pub async fn controller_veto_records(
        &self,
    ) -> Result<Vec<rtk_proto::SignedControllerStatement>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .scan::<rtk_proto::SignedControllerStatement>(
                    crate::store::kind::CONTROLLER_STATEMENT,
                    &[],
                )?
                .into_iter()
                .filter(|(_, record)| {
                    matches!(
                        record.statement.body,
                        rtk_proto::ControllerStatementBody::Veto { .. }
                    )
                })
                .map(|(_, record)| record)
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
            match facts.kt_evidence(ctx.inner.device,&ctx.inner.trust.kt,ctx.now,rtk_types::defaults::KT_MAX_STALENESS) {
                Ok(_)=>{},
                Err(error) if matches!(error.outcome(),Outcome::PolicyInputStale|Outcome::NotAdmitted)=>return Ok(false),
                Err(error)=>return Err(error),
            }
            let certificate=ctx.identity()?.certificate.statement;
            let Some(proof)=facts.kt.iter().filter(|p|p.lookup.entry.devices.contains(&certificate)).max_by_key(|p|p.lookup.head.size)else{return Ok(false);};
            Ok(proof.lookup.entry.attributes.iter().any(|attribute|matches!(attribute,
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint.as_slice()==key.as_bytes()
                        && rtk_kt::verify_role_binding(binding,proof.lookup.head.size,ctx.now).is_ok())))
        }).await
    }
}
