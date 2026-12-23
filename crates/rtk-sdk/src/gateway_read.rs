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
/// Plaintext is returned only after the disclosure transaction commits.
pub struct PreparedGatewayRead {
    /// What the delegate may see: no secret envelope or attachment key, and mentions resolved only
    /// within the thread it reads (§6.8).
    pub view: rtk_api::dto::MessageView,
    pub disclosure: GatewayDisclosure,
}
impl DelegatedEndpoint {
    /// Current non-content inputs for GatewayStore. Final author, delegate and burn checks
    /// still run inside prepare_l3_read after the store authenticates the header credential.
    pub async fn link_facts(
        &self,
        declaration: Declaration,
    ) -> Result<rtk_links::machine::ActionFacts> {
        self.endpoint
            .run(move |ctx| {
                crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
                let marks = crate::facts::marks(ctx.tx)?;
                let active = crate::receive::verdict(crate::facts::device_key(
                    ctx.tx,
                    ctx.now,
                    &ctx.inner.trust,
                    declaration.creator,
                    declaration.device,
                ))?
                .is_ok();
                Ok(rtk_links::machine::ActionFacts {
                    admission_key: None,
                    creator_authorized: active,
                    revoked_capabilities: marks.revoked,
                    visible: true,
                    rate_allowed: true,
                    burned: false,
                    author_allows: true,
                    delegate_authorized: true,
                    burn_synchronized: true,
                })
            })
            .await
    }
    /// Bounded reference page within an already authorized thread. Content still goes through
    /// prepare_read, including a new durable disclosure at the moment it is released.
    pub async fn read_page(
        &self,
        space: SpaceId,
        thread: rtk_types::ThreadId,
        after: rtk_types::Seq,
        limit: usize,
    ) -> Result<(Vec<MessageRef>, rtk_types::Seq)> {
        self.read_page_filtered(space, thread, after, limit, false, false)
            .await
    }
    pub async fn read_page_filtered(
        &self,
        space: SpaceId,
        thread: rtk_types::ThreadId,
        after: rtk_types::Seq,
        limit: usize,
        mentioned: bool,
        replied_to: bool,
    ) -> Result<(Vec<MessageRef>, rtk_types::Seq)> {
        if limit == 0 || limit > 128 {
            return Err(Outcome::Overloaded.into());
        }
        self.endpoint
            .run(move |ctx| {
                crate::delegate::require(
                    ctx,
                    &OperationRequest {
                        space: Some(space),
                        thread: Some(thread),
                        ..OperationRequest::new(GATEWAY_READ, Vec::new())
                    },
                )?;
                let mut references = Vec::new();
                let mut cursor = after;
                for (_, entry) in ctx.tx.scan_after::<crate::InboxEntry>(
                    kind::INBOX,
                    space.as_bytes(),
                    Some(&crate::store::seq_key(space, after)),
                    limit,
                )? {
                    cursor = cursor.max(entry.message.seq);
                    if entry.thread == thread
                        && (!mentioned || entry.mentioned)
                        && (!replied_to || entry.replied_to)
                    {
                        references.push(entry.message);
                    }
                }
                Ok((references, cursor))
            })
            .await
    }
    pub async fn prepare_read(
        &self,
        message: MessageRef,
        recipients: GatewayRecipients,
    ) -> Result<PreparedGatewayRead> {
        self.endpoint
            .run_changed(move |ctx| {
                recipients.validate()?;
                let body = match content(ctx, message, &recipients.gateway)? {
                    Ok(body) => body,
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
                    view: view(ctx, message, &body)?,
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
                crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
                let marks = crate::facts::marks(ctx.tx)?;
                if declaration
                    .creator_revocation_ids
                    .iter()
                    .any(|id| marks.revoked.contains(id))
                    || crate::receive::verdict(crate::facts::device_key(
                        ctx.tx,
                        ctx.now,
                        &ctx.inner.trust,
                        declaration.creator,
                        declaration.device,
                    ))?
                    .is_err()
                {
                    return Err(Outcome::PolicyDenied.into());
                }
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
                        Ok(body) => bodies.push(view(ctx, message, &body)?),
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
                    ctx.inner.keys().signing(),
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
                crate::label_state::record_event(
                    ctx,
                    declaration.space,
                    &rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
                )?;
                let (ledger, _) = crate::label_state::ledger(ctx.tx, declaration.space)?;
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
            ctx.tx
                .scan_after::<GatewayDisclosure>(READS, space.as_bytes(), None, limit)?
                .into_iter()
                .map(|(_, v)| {
                    v.intent
                        .verify(
                            &crate::receive::verdict(crate::evidence::historical_signer(
                                ctx,
                                v.intent.statement.actor,
                                &v.intent,
                            ))?
                            .map_err(|_| crate::store::corrupt("gateway disclosure signer"))?,
                        )
                        .map_err(|_| crate::store::corrupt("gateway disclosure"))?;
                    Ok(v)
                })
                .collect::<Result<Vec<_>>>()
        })
        .await
    }
}
/// What no delegate reads, whatever its author allowed, in the message itself or in a quote of it:
/// a report is the moderator's to open and can hold what the delegate may not read (§9.4, §17.4),
/// and an introduction or a join request is airlock content (§12.9).
fn withheld_from_delegates(payload: &Payload) -> bool {
    matches!(
        payload,
        Payload::Secret(_)
            | Payload::Control(_)
            | Payload::Report(_)
            | Payload::Introduction(_)
            | Payload::JoinRequest(_)
    )
}
/// Whether a delegate that may read `reply` may also read the excerpt it quotes. The excerpt is the
/// quoted author's: that author's consent and the delegate's thread decide, and where this endpoint
/// does not hold the target neither can be established (§12.9, §17.4).
fn quotable(
    ctx: &Ctx<'_>,
    reply: &crate::receive::MessageRecord,
    target: MessageRef,
) -> Result<std::result::Result<(), Outcome>> {
    let Some(quoted) = crate::receive::message(ctx.tx, target.space, target.seq)?
        .filter(|quoted| quoted.reference() == target && quoted.has_content())
    else {
        return Ok(Err(Outcome::TargetUnavailable));
    };
    if quoted.header.statement.thread != reply.header.statement.thread {
        return Ok(Err(Outcome::NotVisible));
    }
    if ctx.tx.exists(
        "native-burn-pending",
        &crate::store::seq_key(target.space, target.seq),
    )? {
        return Ok(Err(Outcome::PolicyInputStale));
    }
    let body = crate::receive::held_body(ctx.tx, &quoted)?;
    if withheld_from_delegates(&body.payload) || crate::dispatch::views_limited(&quoted) {
        return Ok(Err(Outcome::NotVisible));
    }
    crate::receive::verdict(crate::derivation::author_consent(
        ctx,
        target,
        quoted.sender,
        &body,
        rtk_policy::DerivativeKind::Snapshot,
    ))
    .map(|consent| consent.map_err(|_| Outcome::QuoteDeniedByAuthor))
}
/// What a delegate sees of a message [`content`] let it read.
fn view(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    body: &rtk_proto::SealedBody,
) -> Result<rtk_api::dto::MessageView> {
    let held =
        crate::receive::message(ctx.tx, message.space, message.seq)?.ok_or(Outcome::NotFound)?;
    let mut view = crate::dispatch::sealed_view(ctx, message, body)?;
    if let (Some(target), Some(reply)) = (body.reply_to, view.reply.as_mut())
        && let Err(outcome) = quotable(ctx, &held, target)?
    {
        reply.hide_quote(outcome);
    }
    let mentions = crate::surface::scoped_mentions(ctx, &held, &view)?;
    crate::surface::held_view(ctx, &held, view, mentions)
}
fn persist(ctx: &Ctx<'_>, disclosure: GatewayDisclosure) -> Result<()> {
    crate::effect::record_disclosure(ctx, &disclosure.intent)?;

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
        ctx.inner.keys().signing(),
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
    let request = ctx
        .delegate
        .as_ref()
        .ok_or(Outcome::PolicyDenied)?
        .request();
    let effect_key = rtk_crypto::EffectKey::generate(ctx.rng);
    let effect = rtk_crypto::effect_id(
        &space,
        &request,
        disclosure.intent.statement.ledger_id.as_bytes(),
    );
    let attempt = Signed::sign(
        rtk_proto::AttemptRecord {
            attempt_id: disclosure.intent.statement.attempt_id,
            effect_id: effect,
            request_id: request,
            claim_generation: rtk_types::Generation(0),
            effect_class: rtk_types::EffectClass::E1,
            executor: ctx.inner.device,
            time: ctx.now,
            disclosure_ref: Some(disclosure.intent.statement.ledger_id),
            args_commitment: rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
                &effect_key,
                GATEWAY_READ,
                &disclosure.intent.statement.object,
                &disclosure.recipients,
                &effect,
            )?),
        },
        ctx.inner.keys().signing(),
    )?;
    crate::label_state::record_event(
        ctx,
        space,
        &rtk_proto::EvidenceEvent::Attempt(Box::new(rtk_proto::AttemptEvent::new(
            attempt,
            Some(disclosure.intent.clone()),
            Default::default(),
        )?)),
    )?;
    Ok(disclosure)
}
fn content(
    ctx: &Ctx<'_>,
    message: MessageRef,
    gateway: &GatewayDeclaration,
) -> Result<std::result::Result<rtk_proto::SealedBody, Outcome>> {
    let held =
        crate::receive::message(ctx.tx, message.space, message.seq)?.ok_or(Outcome::NotFound)?;
    if held.reference() != message {
        return Err(Outcome::NotFound.into());
    }
    let operation = OperationRequest {
        space: Some(message.space),
        thread: Some(held.header.statement.thread),
        ..OperationRequest::new(GATEWAY_READ, Vec::new())
    };
    crate::delegate::require(ctx, &operation)?;
    let record = crate::space::load(ctx.tx, message.space)?;
    let rules = record.policy.rules(ctx.principal()?);
    if !gateway.independent()
        && (record.policy.policy.min_label == rtk_types::ConfidentialityLabel::HostConfidential
            || !rules.is_some_and(|r| r.host_exports))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
        return Ok(Err(outcome));
    }
    if ctx.tx.exists(
        "native-burn-pending",
        &crate::store::seq_key(message.space, message.seq),
    )? {
        return Err(Outcome::PolicyInputStale.into());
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
        return Ok(Err(Outcome::NotVisible));
    }
    let body = crate::receive::held_body(ctx.tx, &held)?;
    if withheld_from_delegates(&body.payload) {
        return Ok(Err(Outcome::NotVisible));
    }
    crate::derivation::author_consent(
        ctx,
        message,
        held.sender,
        &body,
        rtk_policy::DerivativeKind::Snapshot,
    )?;
    Ok(Ok(body))
}

impl crate::BrokerClient {
    /// L3 read authorization contains no delegate credential or plaintext.
    pub async fn gateway_read(
        &self,
        request: rtk_links::gateway::ReadRequest,
    ) -> Result<Signed<rtk_links::gateway::ReadPermit>> {
        let response = self
            .domain_request(
                "link.l3"
                    .parse()
                    .map_err(|_| SdkError::from(Outcome::Malformed))?,
                "gateway.read".into(),
                request,
            )
            .await?;
        Ok(rtk_codec::from_slice(&response.body)?)
    }
}

impl crate::BrokerClient {
    /// Persist this device's signed state at the gateway broker, before handing a completed
    /// gateway write back to its caller. A restart compares against it without overwriting it.
    pub async fn register_gateway_state(&self) -> Result<()> {
        let state = self.endpoint.device_state().await?;
        let frame = self
            .domain_request(
                "link.l3"
                    .parse()
                    .map_err(|_| SdkError::from(Outcome::Malformed))?,
                "gateway.register".into(),
                state.statement,
            )
            .await?;
        rtk_codec::from_slice(&frame.body).map_err(SdkError::from)
    }
    pub async fn synchronize_gateway(&self) -> Result<crate::StartupState> {
        let challenge = self.endpoint.startup_challenge().await?;
        let frame = self
            .domain_request(
                "link.l3"
                    .parse()
                    .map_err(|_| SdkError::from(Outcome::Malformed))?,
                "gateway.startup".into(),
                challenge,
            )
            .await?;
        self.endpoint
            .synchronize_startup(rtk_codec::from_slice(&frame.body)?, Vec::new())
            .await
    }
}

impl crate::BrokerClient {
    /// Re-read each joined space's execution evidence after restart; no cached head can
    /// satisfy the fresh challenge. Unknown journal domains fail closed in their owner.
    pub async fn synchronize_gateway_evidence(&self) -> Result<()> {
        let spaces = self
            .endpoint
            .run(|ctx| {
                Ok(crate::space::all(ctx.tx)?
                    .into_iter()
                    .map(|s| s.space)
                    .collect::<Vec<_>>())
            })
            .await?;
        for space in spaces {
            self.synchronize_evidence_from(space, "link.l3", "gateway.evidence")
                .await?;
        }
        Ok(())
    }
}

impl crate::BrokerClient {
    /// Import a creator-signed L3 declaration only after the normal broker confirms the
    /// same declaration and generated credential. Replay here materializes an existing
    /// creation proof; it does not assert a new independent journal acknowledgment.
    pub async fn import_gateway_link(
        &self,
        creation: Signed<rtk_links::wire::CreateRequest>,
        credential: Zeroizing<String>,
    ) -> Result<rtk_links::machine::NewLink> {
        let declaration = creation.statement.record.declaration();
        let frame = self
            .domain_request(
                "link.l3"
                    .parse()
                    .map_err(|_| SdkError::from(Outcome::Malformed))?,
                rtk_broker::gateway::INSPECT.into(),
                rtk_broker::gateway::LinkLookup {
                    space: declaration.space,
                    link: declaration.link,
                },
            )
            .await?;
        let current: rtk_links::machine::LinkRecord = rtk_codec::from_slice(&frame.body)?;
        self.endpoint
            .run(move |ctx| {
                crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
                let d = creation.statement.record.declaration();
                if current.declaration() != d {
                    return Err(Outcome::PolicyDenied.into());
                }
                current
                    .authorize_header(Some(&credential), Some(ctx.principal()?))
                    .map_err(|e| SdkError::from(e.outcome()))?;
                creation
                    .statement
                    .record
                    .authorize_header(Some(&credential), Some(ctx.principal()?))
                    .map_err(|e| SdkError::from(e.outcome()))?;
                let facts =
                    crate::facts::load(ctx.tx, d.creator)?.ok_or(Outcome::PolicyInputStale)?;
                let certificate = facts
                    .chain
                    .iter()
                    .find(|c| c.certificate.statement.device == d.device)
                    .ok_or(Outcome::NotAdmitted)?
                    .certificate
                    .statement
                    .clone();
                crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, d.creator, d.device)?;
                crate::label_state::record_event(
                    ctx,
                    d.space,
                    &rtk_proto::EvidenceEvent::Attempt(Box::new(
                        creation.statement.attempt.clone(),
                    )),
                )?;
                crate::links::bind_import(ctx.tx, d)?;
                let (ledger, _) = crate::label_state::ledger(ctx.tx, d.space)?;
                let (link, _) = rtk_links::wire::CreateRequest::verify(
                    creation,
                    &certificate,
                    &ledger,
                    ctx.now,
                )
                .map_err(|e| SdkError::from(e.outcome()))?;
                Ok(link)
            })
            .await
    }
}
