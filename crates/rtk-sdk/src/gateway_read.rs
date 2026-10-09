//! §17.4 and D2: current authority, burn and author consent before a durable read
//! disclosure. Read disclosures are local journaled E1 observations, never external E2/E3.
use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{DelegatedEndpoint, Result, SdkError};
use rtk_links::{machine::Declaration, serving::GatewayRead};
use rtk_policy::{GatewayDeclaration, OperationRequest};
use rtk_proto::{
    DisclosedObject, DisclosureIntent, DisclosurePath, LedgerId, Payload, RecipientClass, Signed,
};
use rtk_types::{HasOutcome, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const GATEWAY_READ: &str = "rtk-sdk.gateway-read";
const READS: &str = "gateway-read-disclosures";

/// Declaration supplied by the operator, never by the delegate request body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRecipients {
    pub gateway: GatewayDeclaration,
    /// Known fetch/model providers (including logging), explicitly outside Ratatoskr control.
    pub services: Vec<String>,
}
impl GatewayRecipients {
    fn validate(&self) -> Result<()> {
        if self
            .gateway
            .operator
            .as_ref()
            .is_none_or(|s| s.trim().is_empty() || s.len() > 1024)
            || self
                .gateway
                .infrastructure
                .as_ref()
                .is_none_or(|s| s.trim().is_empty() || s.len() > 2048)
            || self.services.len() > 32
            || self.services.iter().any(|s| s.is_empty() || s.len() > 1024)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayDisclosure {
    pub intent: Signed<DisclosureIntent>,
    pub delegate: PrincipalId,
    pub recipients: GatewayRecipients,
    pub possible: bool,
}
/// Plaintext is returned only after the disclosure transaction commits. No Debug or Serialize
/// implementation exists: surfaces explicitly choose the fields to release.
pub struct PreparedGatewayRead {
    pub message: MessageRef,
    pub payload: Payload,
    pub disclosure: GatewayDisclosure,
}
impl DelegatedEndpoint {
    pub async fn prepare_read(
        &self,
        message: MessageRef,
        recipients: GatewayRecipients,
    ) -> Result<PreparedGatewayRead> {
        self.endpoint
            .run_changed(move |ctx| {
                recipients.validate()?;
                let payload = match content(ctx, message, &recipients.gateway)? {
                    Ok(payload) => payload,
                    Err(outcome) => return Ok(Err(outcome)),
                };
                let disclosure = record(
                    ctx,
                    message.space,
                    DisclosedObject::Message(message),
                    None,
                    recipients,
                )?;
                rtk_env::failpoint!("gateway.before_plaintext")?;
                Ok(Ok(PreparedGatewayRead {
                    message,
                    payload,
                    disclosure,
                }))
            })
            .await?
            .map_err(SdkError::from)
    }
    /// L3 callers must first authenticate through GatewayStore. Scope is the immutable signed
    /// creation declaration, not a caller-supplied selector. Every read rechecks each source.
    pub async fn prepare_l3_read(
        &self,
        declaration: Declaration,
        recipients: GatewayRecipients,
    ) -> Result<GatewayRead> {
        self.endpoint
            .run_changed(move |ctx| {
                recipients.validate()?;
                let principal = ctx.principal()?;
                if declaration.expiry <= ctx.now
                    || declaration.gateway.as_ref().is_none_or(|g| {
                        g.principal != principal || g.declaration != recipients.gateway
                    })
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let rtk_proto::ApprovalScope::Resolved(sources) = &declaration.scope else {
                    return Err(Outcome::PolicyDenied.into());
                };
                if sources.is_empty() || sources.len() > 64 {
                    return Err(Outcome::Malformed.into());
                }
                let mut bodies = Vec::new();
                for (seq, header_digest) in sources {
                    let message = MessageRef {
                        space: declaration.space,
                        seq: *seq,
                        header_digest: *header_digest,
                    };
                    match content(ctx, message, &recipients.gateway)? {
                        Ok(payload) => bodies.push(payload),
                        Err(outcome) => return Ok(Err(outcome)),
                    }
                }
                let body = Zeroizing::new(
                    serde_json::to_vec(&bodies).map_err(|_| SdkError::from(Outcome::Malformed))?,
                );
                let id = LedgerId::from_bytes(ctx.random());
                let effect_key = rtk_crypto::EffectKey::generate(&mut *ctx.rng);
                let attempt = rtk_proto::AttemptRecord {
                    attempt_id: rtk_types::AttemptId::from_bytes(ctx.random()),
                    effect_id: rtk_types::EffectId::from_bytes(ctx.random()),
                    request_id: ctx
                        .delegate
                        .as_ref()
                        .ok_or(Outcome::PolicyDenied)?
                        .request(),
                    claim_generation: rtk_types::Generation(0),
                    effect_class: rtk_types::EffectClass::E1,
                    executor: ctx.inner.device,
                    time: ctx.now,
                    disclosure_ref: Some(id),
                    args_commitment: rtk_proto::ArgsCommitment([0; 32]),
                };
                let event = GatewayRead::disclosure_event(
                    &declaration,
                    &body,
                    id,
                    attempt,
                    &effect_key,
                    ctx.inner.keys.signing(),
                )
                .map_err(|e| SdkError::from(e.outcome()))?;
                let intent = event
                    .disclosure()
                    .ok_or(Outcome::JournalUnavailable)?
                    .clone();
                persist(
                    ctx,
                    GatewayDisclosure {
                        intent,
                        delegate: ctx
                            .delegate
                            .as_ref()
                            .ok_or(Outcome::PolicyDenied)?
                            .principal(),
                        recipients,
                        possible: true,
                    },
                )?;
                // The locally signed event and monotonically numbered local journal are committed
                // in this transaction. Replay makes the pre-response exposure conservatively possible.
                let position: u64 = ctx
                    .tx
                    .get(kind::SINGLETON, b"gateway-read-position")?
                    .unwrap_or(0);
                let position = position.checked_add(1).ok_or(Outcome::Overloaded)?;
                ctx.tx
                    .put(kind::SINGLETON, b"gateway-read-position", &position)?;
                ctx.tx
                    .put("gateway-read-events", &position.to_be_bytes(), &event)?;
                let mut ledger = rtk_labels::DisclosureLedger::new(declaration.space);
                ledger
                    .replay(
                        rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
                        rtk_types::Seq(position),
                        &mut rtk_labels::LabelHistory::new(),
                    )
                    .map_err(|e| SdkError::from(e.outcome()))?;
                let read =
                    GatewayRead::authorized(&declaration, &ledger, id, body, &effect_key, ctx.now)
                        .map_err(|e| SdkError::from(e.outcome()))?;
                rtk_env::failpoint!("gateway.before_plaintext")?;
                Ok(Ok(read))
            })
            .await?
            .map_err(SdkError::from)
    }
}
impl crate::Endpoint {
    pub async fn gateway_disclosures(
        &self,
        space: SpaceId,
        limit: usize,
    ) -> Result<Vec<GatewayDisclosure>> {
        if limit == 0 || limit > 128 {
            return Err(Outcome::Overloaded.into());
        }
        self.run(move |ctx| {
            Ok(ctx
                .tx
                .scan_after::<GatewayDisclosure>(READS, space.as_bytes(), None, limit)?
                .into_iter()
                .map(|(_, v)| v)
                .collect())
        })
        .await
    }
}
fn persist(ctx: &Ctx<'_>, disclosure: GatewayDisclosure) -> Result<()> {
    crate::effect::record_disclosure(ctx.tx, &disclosure.intent)?;
    let key = [
        disclosure.intent.statement.space.as_bytes().as_slice(),
        disclosure.intent.statement.ledger_id.as_bytes(),
    ]
    .concat();
    ctx.tx.put(READS, &key, &disclosure)
}
fn record(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    object: DisclosedObject,
    expiry: Option<Timestamp>,
    recipients: GatewayRecipients,
) -> Result<GatewayDisclosure> {
    let intent = Signed::sign(
        DisclosureIntent {
            ledger_id: LedgerId::from_bytes(ctx.random()),
            attempt_id: rtk_types::AttemptId::from_bytes(ctx.random()),
            space,
            object,
            path: DisclosurePath::GatewayRead,
            recipient_class: RecipientClass::Gateway,
            host_operated: !recipients.gateway.independent(),
            actor: ctx.inner.device,
            time: ctx.now,
            expiry,
        },
        ctx.inner.keys.signing(),
    )?;
    let disclosure = GatewayDisclosure {
        intent,
        delegate: ctx
            .delegate
            .as_ref()
            .ok_or(Outcome::PolicyDenied)?
            .principal(),
        recipients,
        possible: true,
    };
    persist(ctx, disclosure.clone())?;
    Ok(disclosure)
}
fn content(
    ctx: &Ctx<'_>,
    message: MessageRef,
    gateway: &GatewayDeclaration,
) -> Result<std::result::Result<Payload, Outcome>> {
    let held =
        crate::receive::message(ctx.tx, message.space, message.seq)?.ok_or(Outcome::NotFound)?;
    let operation = OperationRequest {
        space: Some(message.space),
        thread: Some(held.header.statement.thread),
        ..OperationRequest::new(GATEWAY_READ, Vec::new())
    };
    crate::delegate::require(ctx, &operation)?;
    let record = crate::space::load(ctx.tx, message.space)?;
    let rules = record
        .policy
        .authority
        .get(&ctx.principal()?)
        .map(|a| &a.statement.rules);
    if !gateway.independent()
        && (record.policy.policy.min_label == rtk_types::ConfidentialityLabel::HostConfidential
            || !rules.is_some_and(|r| r.host_exports))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
        return Ok(Err(outcome));
    }
    let feed = ctx
        .tx
        .get::<rtk_retention::feed::BurnFeed>(kind::BURN_FEED, message.space.as_bytes())?
        .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(message.space));
    feed.check_gate(
        rtk_retention::feed::GatedAction::GatewayDerivative,
        ctx.now,
        rtk_types::defaults::BURN_SYNC_MAX_STALENESS,
    )?;
    if held.header.statement.burn_class.is_per_principal() {
        return Err(Outcome::PolicyDenied.into());
    }
    let bytes = crate::receive::message_body(ctx.tx, message.space, message.seq)?
        .ok_or(Outcome::NotVisible)?;
    let body = rtk_proto::SealedBody::from_plaintext(&bytes)?;
    if matches!(body.payload, Payload::Secret(_) | Payload::Control(_)) {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::derivation::author_consent(
        ctx,
        message,
        held.sender,
        &body,
        rtk_policy::DerivativeKind::Snapshot,
    )?;
    Ok(Ok(body.payload))
}
