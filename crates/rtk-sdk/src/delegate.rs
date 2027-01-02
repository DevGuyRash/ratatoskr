//! Delegate contexts for §10.6 and §17.4. Authorization remains in rtk-policy and runs
//! in the same endpoint transaction as the operation. Attribution is an authenticated,
//! sealed control preceding the attributed message, with the capability in its header.
use std::sync::Arc;

use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_policy::{Boundary, CapabilityToken, OperationRequest};
use rtk_proto::{CapabilityRef, ControlPayload, IdempotencyKey, Payload, Signed, Statement};
use rtk_types::{
    Generation, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, ThreadId, WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};

pub(crate) const CONTROL: &str = "rtk-sdk.on-behalf-of";
const ATTRIBUTION: &str = "delegate-attribution";
const RETRY: &str = "delegate-idempotency";
const REVOKED: &str = "delegate-revoked";
const CLAIMANT: &str = "delegate-claim";
/// The operation a delegate reads a space's messages by, at a gateway and on its parent's own
/// machine. Every build registers it.
pub const GATEWAY_READ: &str = "rtk-sdk.gateway-read";

/// The gateway authenticates possession (or the holder's HTTP signature) before constructing
/// this context. The SDK independently verifies the capability against current space policy.
/// It carries no gateway credential fallback and exposes no secret through Debug/Serialize.
#[derive(Clone)]
pub struct DelegateContext {
    principal: PrincipalId,
    token: Arc<CapabilityToken>,
    holder: VerifyingKey,
    bearer: bool,
    request: RequestId,
    pub(crate) typed_request: Option<RequestId>,
    pub(crate) gateway_use: bool,
}
impl DelegateContext {
    pub fn new(
        principal: PrincipalId,
        token: CapabilityToken,
        holder: VerifyingKey,
        bearer: bool,
        request: RequestId,
    ) -> Self {
        Self {
            principal,
            token: Arc::new(token),
            holder,
            bearer,
            request,
            typed_request: None,
            gateway_use: false,
        }
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn request(&self) -> RequestId {
        self.request
    }
    fn capability(&self) -> CapabilityRef {
        CapabilityRef(self.token.to_bytes())
    }
}

/// Non-secret, device-signed attribution. The digest binds the exact delegate capability
/// carried by the attributed message, never a replacement gateway token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateAttribution {
    pub principal: PrincipalId,
    pub gateway: PrincipalId,
    pub device: rtk_types::DeviceId,
    pub space: SpaceId,
    pub message: IdempotencyKey,
    pub holder: VerifyingKey,
    pub bearer: bool,
    pub capability_digest: [u8; 32],
    pub operation: String,
}
impl Statement for DelegateAttribution {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.on-behalf-of/1", KeyClass::Device)
    }
}

/// Only delegate-safe operations are exposed; all writes carry attribution and the caller's
/// token. Reads are provided by the disclosure preparation API, never by Endpoint::body.
#[derive(Clone)]
pub struct DelegatedEndpoint {
    pub(crate) endpoint: Endpoint,
}
/// Current metadata for a delegated request; no sealed arguments or result bytes.
#[derive(Clone, Debug)]
pub struct DelegateRequestInfo {
    pub thread: ThreadId,
    pub deadline: rtk_types::Timestamp,
    pub claim: Option<(Generation, rtk_types::Timestamp)>,
    pub last_generation: Generation,
    /// Current deadline after all observed renewals.
    pub claim_expires_at: Option<rtk_types::Timestamp>,
    pub result: Option<(rtk_proto::ResultStatus, MessageRef)>,
}
impl Endpoint {
    pub fn delegate(&self, context: DelegateContext) -> DelegatedEndpoint {
        let mut endpoint = self.clone();
        endpoint.delegate = Some(Arc::new(context));
        DelegatedEndpoint { endpoint }
    }
    /// The gateway calls this when it records a contract violation. It survives restart and
    /// affects queued work as well as new operations. A fresh qualification clears the hold.
    pub async fn set_delegate_revoked(&self, principal: PrincipalId, revoked: bool) -> Result<()> {
        self.run(move |ctx| {
            if !revoked {
                crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
                return ctx.tx.put(REVOKED, principal.as_bytes(), &false);
            }
            hold(ctx, principal)
        })
        .await
    }
    pub async fn delegate_attribution(
        &self,
        message: MessageRef,
    ) -> Result<Option<DelegateAttribution>> {
        self.run(move |ctx| {
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .ok_or(Outcome::NotFound)?;
            if held.reference() != message {
                return Err(Outcome::NotFound.into());
            }
            recorded_attribution(
                ctx,
                message.space,
                held.header.statement.sender_device,
                held.header.statement.idempotency_key,
            )
            .map(|signed| signed.map(|signed| signed.statement))
        })
        .await
    }
}
/// Refuse everything this principal does from now on, its queued work included.
pub(crate) fn hold(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    ctx.tx.put(REVOKED, principal.as_bytes(), &true)
}
impl DelegatedEndpoint {
    /// Upper bound for a registration. Execution still needs current authorization.
    pub async fn credential_expiry(&self, space: SpaceId) -> Result<rtk_types::Timestamp> {
        self.endpoint
            .run(move |ctx| {
                let token = &ctx.delegate.as_ref().ok_or(Outcome::PolicyDenied)?.token;
                let record = crate::space::load(ctx.tx, space)?;
                let issuer = crate::capability::issuer(ctx, &record, token)?;
                Ok(rtk_policy::capability_expiry(token, issuer.root)?)
            })
            .await
    }

    pub async fn request(
        &self,
        id: RequestId,
        spec: crate::RequestSpec,
    ) -> Result<(OutboxId, RequestId)> {
        let (endpoint, spec) = self.asking(id, spec)?;
        endpoint.request(spec).await
    }

    /// The same, where a repeated call is known by `intent`: it returns what the first one queued,
    /// and another call under the same ID is `cas-conflict`.
    pub async fn request_idempotent(
        &self,
        id: RequestId,
        spec: crate::RequestSpec,
        intent: [u8; 32],
    ) -> Result<(OutboxId, RequestId)> {
        let (endpoint, spec) = self.asking(id, spec)?;
        endpoint
            .request_with_id_idempotent(spec, Some(id), id, intent)
            .await
    }

    /// This endpoint and `spec` as the delegate asks it, under the delegate's own capability.
    fn asking(
        &self,
        id: RequestId,
        mut spec: crate::RequestSpec,
    ) -> Result<(Endpoint, crate::RequestSpec)> {
        let mut context = (**self
            .endpoint
            .delegate
            .as_ref()
            .ok_or(Outcome::PolicyDenied)?)
        .clone();
        context.typed_request = Some(id);
        spec.capability = context.capability();
        let mut endpoint = self.endpoint.clone();
        endpoint.delegate = Some(Arc::new(context));
        Ok((endpoint, spec))
    }

    pub async fn request_info(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<DelegateRequestInfo> {
        self.endpoint
            .run(move |ctx| {
                if let Some(held) = crate::request::load(ctx.tx, space, request)? {
                    return request_info(ctx, &held);
                }
                let pending =
                    crate::ops::queued_request(ctx, space, request)?.ok_or(Outcome::NotFound)?;
                require(
                    ctx,
                    &OperationRequest {
                        space: Some(space),
                        thread: Some(pending.thread),
                        ..OperationRequest::new("progress.send", Vec::new())
                    },
                )?;
                Ok(DelegateRequestInfo {
                    thread: pending.thread,
                    deadline: pending.deadline,
                    last_generation: Generation(0),
                    claim: None,
                    claim_expires_at: None,
                    result: None,
                })
            })
            .await
    }
    pub async fn send_text(
        &self,
        space: SpaceId,
        thread: ThreadId,
        text: String,
    ) -> Result<OutboxId> {
        self.endpoint.send_text(space, thread, text).await
    }
    pub async fn reply(
        &self,
        space: SpaceId,
        thread: ThreadId,
        target: MessageRef,
        text: String,
        automatic: Option<bool>,
    ) -> Result<OutboxId> {
        if target.space != space {
            return Err(Outcome::TargetMismatch.into());
        }
        self.authorize(OperationRequest {
            space: Some(space),
            thread: Some(thread),
            ..OperationRequest::new("send", Vec::new())
        })
        .await?;
        self.endpoint
            .reply_stating(target, thread, text, None, automatic)
            .await
    }
    pub async fn claim(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        generation: Generation,
    ) -> Result<OutboxId> {
        self.claim_for(space, thread, request, generation, crate::CLAIM_LEASE)
            .await
    }

    /// Delegate the same lease the gateway was asked to claim.
    pub async fn claim_for(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        generation: Generation,
        lease: rtk_types::DurationMs,
    ) -> Result<OutboxId> {
        self.authorize(OperationRequest {
            space: Some(space),
            thread: Some(thread),
            ..OperationRequest::new("claim", Vec::new())
        })
        .await?;
        self.endpoint
            .run(move |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                if held.header.statement.thread != thread {
                    return Err(Outcome::TargetMismatch.into());
                }
                Ok(())
            })
            .await?;
        self.endpoint
            .claim_for(space, thread, request, generation, lease)
            .await
    }
    pub async fn result(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        status: rtk_proto::ResultStatus,
        output: Vec<u8>,
    ) -> Result<OutboxId> {
        self.check_result_thread(space, thread, request).await?;
        self.endpoint
            .send_result(space, thread, request, status, output)
            .await
    }

    /// Return a fenced result with an optional reply in the delegate's scope.
    pub async fn result_at(
        &self,
        space: SpaceId,
        thread: ThreadId,
        result: rtk_proto::ResultPayload,
        generation: Generation,
        reply_to: Option<MessageRef>,
    ) -> Result<OutboxId> {
        self.check_result_thread(space, thread, result.request)
            .await?;
        if let Some(target) = reply_to {
            let target_thread = self
                .endpoint
                .history_entry(target)
                .await?
                .filter(|_| target.space == space)
                .ok_or(Outcome::NotFound)?
                .thread;
            self.authorize(OperationRequest {
                space: Some(space),
                thread: Some(target_thread),
                ..OperationRequest::new("send", Vec::new())
            })
            .await?;
        }
        self.endpoint
            .result_at(space, thread, result, generation, reply_to)
            .await
    }

    async fn check_result_thread(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
    ) -> Result<()> {
        self.authorize(OperationRequest {
            space: Some(space),
            thread: Some(thread),
            ..OperationRequest::new("progress.send", Vec::new())
        })
        .await?;
        self.endpoint
            .run(move |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                if held.header.statement.thread != thread {
                    return Err(Outcome::TargetMismatch.into());
                }
                Ok(())
            })
            .await?;
        Ok(())
    }
    /// Extend the delegate's own claim, with a note.
    pub async fn renew_for(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        note: String,
        generation: Generation,
        lease: rtk_types::DurationMs,
    ) -> Result<OutboxId> {
        self.endpoint
            .renew_for(space, thread, request, note, generation, lease)
            .await
    }
    /// Give the delegate's own claim back.
    pub async fn release_claim(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        generation: Generation,
    ) -> Result<OutboxId> {
        self.endpoint
            .release_claim(space, thread, request, generation)
            .await
    }
    /// Check authority immediately before a separate public service boundary (for example
    /// custodian use). It never substitutes for that service's own action-time checks.
    pub async fn authorize(&self, operation: OperationRequest) -> Result<()> {
        self.endpoint.run(move |ctx| require(ctx, &operation)).await
    }
}

/// Gateway bearer ceilings cover the operations the remote boundary exposes. Native-only
/// SDK exports (for example backup under `read`) must not turn ordinary R1 reads into an
/// act right. The policy crate still owns both the core ceiling and the current operation.
pub(crate) fn authority_registry(ctx: &Ctx<'_>, op: &str) -> Result<rtk_policy::OperationRegistry> {
    let mut registry = rtk_policy::OperationRegistry::core();
    if !registry.contains(op) && ctx.inner.registry.contains(op) {
        registry.register(ctx.inner.registry.resolve(op))?;
    }
    Ok(registry)
}

pub(crate) fn require(ctx: &Ctx<'_>, operation: &OperationRequest) -> Result<()> {
    let delegate = ctx.delegate.as_ref().ok_or(Outcome::PolicyDenied)?;
    if delegate.bearer {
        crate::withdrawal::require_named(ctx.tx, "reach.r1")?;
    }
    if delegate.bearer && delegate.holder != ctx.inner.keys().verifying_key() {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::recovery_evidence::require_ready(ctx)?;
    let space = operation.space.ok_or(Outcome::PolicyDenied)?;
    crate::facts::require_fresh_in(ctx, space)?;
    if ctx
        .tx
        .get::<bool>(REVOKED, delegate.principal.as_bytes())?
        .unwrap_or(false)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if operation.wake_requested != WakeLevel::None {
        return Err(Outcome::UnsupportedForReachClass.into());
    }
    let record = crate::space::load(ctx.tx, space)?;
    crate::space::require_sendable(&record)?;
    let registry = authority_registry(ctx, &operation.op)?;
    if delegate.bearer
        && !rtk_policy::gateway_bearer_allowed(
            &registry,
            &registry.resolve(&operation.op).required_rights,
        )
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let rights = crate::receive::operation_authority(
        ctx,
        &record,
        &ctx.identity()?.certificate.statement,
        operation,
        &delegate.capability(),
        delegate.holder,
        Boundary::ToolCall,
        true,
    )?;
    if delegate.bearer && !rtk_policy::gateway_bearer_allowed(&registry, &rights) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// What a delegate that may work in the thread of `held` is told of it.
pub(crate) fn request_info(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<DelegateRequestInfo> {
    require(
        ctx,
        &OperationRequest {
            space: Some(held.space),
            thread: Some(held.header.statement.thread),
            ..OperationRequest::new("progress.send", Vec::new())
        },
    )?;
    Ok(DelegateRequestInfo {
        thread: held.header.statement.thread,
        deadline: held.deadline,
        last_generation: held.last_generation(ctx.tx)?,
        claim: held.claim.map(|c| (c.generation, c.at)),
        claim_expires_at: held.claim.map(|c| c.expires()),
        result: held.result.clone(),
    })
}

fn operation(compose: &Compose) -> Result<OperationRequest> {
    let op = match &compose.payload {
        Payload::Text(_) => "send",
        Payload::Request(request) => &request.op,
        Payload::Progress(_)
            if compose
                .state_change
                .as_ref()
                .is_some_and(|(change, _)| change.is_claim()) =>
        {
            "claim"
        }
        Payload::Progress(_) | Payload::Result(_) => "progress.send",
        _ => return Err(Outcome::UnsupportedForReachClass.into()),
    };
    Ok(OperationRequest {
        space: Some(compose.space),
        thread: Some(compose.thread),
        wake_requested: compose.wake,
        ..OperationRequest::new(
            op,
            match &compose.payload {
                Payload::Request(r) => r.args.clone(),
                _ => Vec::new(),
            },
        )
    })
}

#[derive(Serialize, Deserialize)]
struct Retry {
    digest: [u8; 32],
    outbox: OutboxId,
}
fn retry_key(context: &DelegateContext, compose: &Compose) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(
        context.principal,
        compose.space,
        compose.payload.kind(),
        compose.state_change,
        context.request,
    ))?)
}
fn digest(compose: &Compose) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.delegate.operation/1",
        &(
            compose.space,
            compose.thread,
            &compose.payload,
            &compose.reply_to,
            &compose.quote,
            &compose.audience,
            &compose.state_change,
            &compose.burn,
            matches!(compose.payload, Payload::Request(_))
                .then(|| compose.request.as_ref().map(|r| (r.request_id, r.parent))),
        ),
    )?)
}
/// The delegate that took the claim of `request` at `generation`, or none if this device took it
/// for its own agent. Only a claim the broker sequenced counts.
fn claimant(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    generation: Generation,
) -> Result<Option<PrincipalId>> {
    ctx.tx
        .get(CLAIMANT, &claim_key(space, request, generation)?)
}
fn claim_key(space: SpaceId, request: RequestId, generation: Generation) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(space, request, generation))?)
}
/// The broker sequenced a claim: keep who took it, as its author attributed it.
pub(crate) fn claimed(tx: &crate::store::Tx<'_>, header: &rtk_proto::PublicHeader) -> Result<()> {
    let key = claim_key(
        header.space,
        header.subject_request(),
        header.claim_generation,
    )?;
    let attribution: Option<Signed<DelegateAttribution>> = tx.get(
        ATTRIBUTION,
        &attribution_key(header.space, header.sender_device, header.idempotency_key)?,
    )?;
    match attribution {
        Some(signed) => tx.put(CLAIMANT, &key, &signed.statement.principal),
        None => tx.delete(CLAIMANT, &key),
    }
}
/// Called before allocating an outbox ID. A retry is still authorized against current policy.
pub(crate) fn before(ctx: &Ctx<'_>, compose: &Compose) -> Result<Option<OutboxId>> {
    let Some(delegate) = &ctx.delegate else {
        return Ok(None);
    };
    require(ctx, &operation(compose)?)?;
    if matches!(compose.payload, Payload::Request(_))
        && compose.request.as_ref().is_some_and(|r| r.parent.is_none())
    {
        require(
            ctx,
            &OperationRequest {
                space: Some(compose.space),
                thread: Some(compose.thread),
                ..OperationRequest::new("request:root", Vec::new())
            },
        )?;
    }
    if compose
        .state_change
        .as_ref()
        .is_some_and(|(change, _)| change.is_claim())
    {
        let request = compose
            .request
            .as_ref()
            .ok_or(Outcome::Malformed)?
            .request_id;
        let generation = compose.state_change.as_ref().ok_or(Outcome::Fenced)?.1;
        // This device holds the request already, for its own agent or for another delegate. The
        // broker sees one device and cannot tell them apart.
        if let Some(held) = crate::request::load(ctx.tx, compose.space, request)?
            && let Some(claim) = held.claim
            && claim.is_own(ctx)
            && (claim.generation >= generation || claim.expires() > ctx.now)
            && claimant(ctx, compose.space, request, claim.generation)? != Some(delegate.principal)
        {
            return Err(Outcome::Fenced.into());
        }
    }

    // The claim is this device's to everybody else. Among its delegates it is the one's that took
    // it: nobody else extends it, gives it back or reports its result.
    let own_claim = match (&compose.payload, &compose.state_change) {
        (Payload::Result(result), change) => Some((result.request, change.as_ref())),
        (_, Some(change)) if !change.0.is_claim() => Some((
            compose
                .request
                .as_ref()
                .ok_or(Outcome::Malformed)?
                .request_id,
            Some(change),
        )),
        _ => None,
    };
    if let Some((request, change)) = own_claim {
        let generation = change.ok_or(Outcome::Fenced)?.1;
        let owner = claimant(ctx, compose.space, request, generation)?;
        if owner != Some(delegate.principal) {
            return Err(Outcome::Fenced.into());
        }
    }
    if let Some(previous) = ctx.tx.get::<Retry>(RETRY, &retry_key(delegate, compose)?)? {
        if previous.digest != digest(compose)? {
            return Err(Outcome::CasConflict.into());
        }
        return Ok(Some(previous.outbox));
    }
    if matches!(compose.payload, Payload::Request(_)) {
        let request = compose
            .request
            .as_ref()
            .ok_or(Outcome::Malformed)?
            .request_id;
        if ctx.tx.exists(
            "delegate-request",
            &rtk_codec::to_vec(&(compose.space, request))?,
        )? || crate::request::load(ctx.tx, compose.space, request)?.is_some()
        {
            return Err(Outcome::CasConflict.into());
        }
    }
    Ok(None)
}
/// The control and operation commit together; receivers learn attribution before the message.
pub(crate) fn record(
    ctx: &mut Ctx<'_>,
    compose: &Compose,
    id: OutboxId,
) -> Result<Option<CapabilityRef>> {
    let Some(delegate) = ctx.delegate.clone() else {
        return Ok(None);
    };
    let record = crate::space::load(ctx.tx, compose.space)?;
    let root = crate::capability::issuer(ctx, &record, &delegate.token)?.root;
    let capability = if delegate.bearer {
        // Public headers must never contain the HTTPS bearer credential. Biscuit sealing
        // removes its private proof without changing authority. The sealed transport form
        // has a different registry hash, so recipients cannot use it as HTTPS identity.
        // Authority decisions here and at receipt remain owned by rtk-policy.
        let sealed = delegate
            .token
            .sealed_bytes(root)
            .map_err(|_| SdkError::from(Outcome::PolicyDenied))?;
        CapabilityRef(sealed)
    } else {
        delegate.capability()
    };
    let capability = if matches!(compose.payload, Payload::Text(_)) {
        let proof: rtk_broker::wire::ProxySend = (root, delegate.holder.to_bytes(), capability);
        CapabilityRef(rtk_codec::to_vec(&proof)?)
    } else {
        capability
    };
    let attribution = DelegateAttribution {
        principal: delegate.principal,
        gateway: ctx.principal()?,
        device: ctx.inner.device,
        space: compose.space,
        message: IdempotencyKey(id.0),
        holder: delegate.holder,
        bearer: delegate.bearer,
        capability_digest: rtk_crypto::sha256(&capability.0),
        operation: operation(compose)?.op,
    };
    if matches!(compose.payload, Payload::Request(_)) {
        let request = compose
            .request
            .as_ref()
            .ok_or(Outcome::Malformed)?
            .request_id;
        ctx.tx.put(
            "delegate-request",
            &rtk_codec::to_vec(&(compose.space, request))?,
            &delegate.principal,
        )?;
    }
    // Only the exact request our gate admitted gets own-operation consent.
    if delegate.gateway_use && attribution.operation == "secret.use" {
        ctx.tx.put(
            "gateway-use",
            &id.0,
            &(delegate.principal, attribution.capability_digest),
        )?;
    }
    let signed = Signed::sign(attribution.clone(), ctx.inner.keys().signing())?;
    ctx.tx.put(
        ATTRIBUTION,
        &attribution_key(attribution.space, attribution.device, attribution.message)?,
        &signed,
    )?;
    ctx.tx.put(
        RETRY,
        &retry_key(&delegate, compose)?,
        &Retry {
            digest: digest(compose)?,
            outbox: id,
        },
    )?;
    ctx.delegate = None;
    let result = crate::outbox::queue(
        ctx,
        Compose::new(
            compose.space,
            compose.thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(&signed)?,
            }),
        ),
    );
    ctx.delegate = Some(delegate);
    result?;
    Ok(Some(capability))
}
fn attribution_key(
    space: SpaceId,
    device: rtk_types::DeviceId,
    message: IdempotencyKey,
) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(space, device, message))?)
}
/// The attribution a gateway recorded for `message`, if any; an error is this endpoint's own
/// storage failing, never a verdict about the message.
pub(crate) fn recorded_attribution(
    ctx: &Ctx<'_>,
    space: SpaceId,
    device: rtk_types::DeviceId,
    message: IdempotencyKey,
) -> Result<Option<Signed<DelegateAttribution>>> {
    let key = attribution_key(space, device, message)?;
    let signed: Option<Signed<DelegateAttribution>> = ctx.tx.get(ATTRIBUTION, &key)?;
    if let Some(signed) = &signed {
        signed
            .verify(
                &crate::receive::verdict(crate::evidence::historical_signer(ctx, device, signed))?
                    .map_err(|_| crate::store::corrupt("delegate attribution signer"))?,
            )
            .map_err(|_| crate::store::corrupt("delegate attribution"))?;
    }
    Ok(signed)
}
/// What this endpoint holds about who wrote the message with `header`: its author's own statement
/// that a delegate did, if it made one. None means that no such statement is held here.
pub(crate) fn attribution_of(
    ctx: &Ctx<'_>,
    header: &rtk_proto::PublicHeader,
) -> Result<Option<Signed<DelegateAttribution>>> {
    recorded_attribution(
        ctx,
        header.space,
        header.sender_device,
        header.idempotency_key,
    )
}
/// The delegate that wrote the message with `header` for its author, where this endpoint knows.
pub(crate) fn writer(
    ctx: &Ctx<'_>,
    header: &rtk_proto::PublicHeader,
) -> Result<Option<PrincipalId>> {
    Ok(attribution_of(ctx, header)?.map(|signed| signed.statement.principal))
}
/// Take over the attribution that came with a copy of an old message (an archive's page, a
/// backup). The author's signature says who wrote it, and nothing of whoever kept the copy does.
/// A name this endpoint knows as somebody's own is left out, and the copy shows its author alone.
pub(crate) fn keep_attribution(
    ctx: &Ctx<'_>,
    header: &rtk_proto::PublicHeader,
    signed: &Signed<DelegateAttribution>,
) -> Result<()> {
    let a = &signed.statement;
    if a.space != header.space
        || a.device != header.sender_device
        || a.message != header.idempotency_key
        || header
            .capability_ref
            .as_ref()
            .is_none_or(|token| rtk_crypto::sha256(&token.0) != a.capability_digest)
        || crate::facts::signed_by(ctx.tx, a.device, signed)? != Some(a.gateway)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    signed.verify(&crate::evidence::historical_signer(ctx, a.device, signed)?)?;
    match attribution_of(ctx, header)? {
        Some(held) if held == *signed => Ok(()),
        // A delegate is no member, and must not pass for one.
        None if crate::facts::load(ctx.tx, a.principal)?.is_some() => {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Policy,
                "a delegate under a known name is not shown",
                space = a.space,
                delegate = a.principal
            );
            Ok(())
        }
        Some(_) => Err(Outcome::PolicyDenied.into()),
        None => ctx.tx.put(
            ATTRIBUTION,
            &attribution_key(a.space, a.device, a.message)?,
            signed,
        ),
    }
}
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let signed: Signed<DelegateAttribution> = rtk_codec::from_slice(bytes)?;
    let a = &signed.statement;
    if a.space != space || a.gateway != sender || a.operation.len() > 128 {
        return Err(Outcome::PolicyDenied.into());
    }
    // A delegate is no member: under a member's name its words would pass for that member's.
    if crate::space::roster(ctx, space)?
        .iter()
        .any(|member| member.principal == a.principal)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::facts::sent(ctx, sender, a.device, &signed)?;
    let key = attribution_key(space, a.device, a.message)?;
    if recorded_attribution(ctx, space, a.device, a.message)?.is_some_and(|old| old != signed) {
        return Err(Outcome::PolicyDenied.into());
    }
    ctx.tx.put(ATTRIBUTION, &key, &signed)
}
/// A proxy's public proof must agree with the sealed attribution and the issuer
/// the space certified. Verify the enclosed token at each boundary as usual.
fn presented(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    kind: &rtk_types::Kind,
    capability: &CapabilityRef,
    holder: VerifyingKey,
) -> Result<CapabilityRef> {
    if *kind != rtk_types::Kind::Text {
        return Ok(capability.clone());
    }
    let (root, key, enclosed): rtk_broker::wire::ProxySend =
        rtk_codec::from_slice(&capability.0).map_err(|_| Outcome::PolicyDenied)?;
    let token = CapabilityToken::from_bytes(enclosed.0.clone())?;
    if key != holder.to_bytes() || crate::capability::issuer(ctx, record, &token)?.root != root {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(enclosed)
}

/// Step 4 for a message a gateway delegated: `attribution` is what the gateway recorded for it,
/// read by the caller (none for an ordinary message). An error of this endpoint's own storage
/// is returned as such, not as a verdict about the message.
pub(crate) fn check_received(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    header: &rtk_proto::PublicHeader,
    sender: &rtk_proto::DeviceCertificate,
    payload: &Payload,
    attribution: Option<DelegateAttribution>,
) -> Result<()> {
    let Some(a) = attribution else {
        if header.kind == rtk_types::Kind::Text && header.capability_ref.is_some() {
            return Err(Outcome::PolicyDenied.into());
        }
        return Ok(());
    };
    let token = header
        .capability_ref
        .as_ref()
        .ok_or(Outcome::PolicyDenied)?;
    if a.gateway != sender.principal
        || a.capability_digest != rtk_crypto::sha256(&token.0)
        || header.wake_requested != WakeLevel::None
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let token = presented(ctx, record, &header.kind, token, a.holder)?;
    let op = match payload {
        Payload::Text(_) => "send",
        Payload::Request(request) => &request.op,
        Payload::Progress(_)
            if header
                .claimed_state_change
                .is_some_and(rtk_proto::StateChange::is_claim) =>
        {
            "claim"
        }
        Payload::Progress(_) | Payload::Result(_) => "progress.send",
        _ => return Err(Outcome::UnsupportedForReachClass.into()),
    };
    if op != a.operation {
        return Err(Outcome::PolicyDenied.into());
    }
    if a.bearer
        && !rtk_policy::gateway_bearer_allowed(
            &authority_registry(ctx, op)?,
            &ctx.inner.registry.resolve(op).required_rights,
        )
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let operation = OperationRequest {
        space: Some(record.space),
        thread: Some(header.thread),
        ..OperationRequest::new(
            op,
            match payload {
                Payload::Request(r) => r.args.clone(),
                _ => Vec::new(),
            },
        )
    };
    if matches!(payload, Payload::Request(_)) && header.parent_request.is_none() {
        let root = OperationRequest {
            space: Some(record.space),
            thread: Some(header.thread),
            ..OperationRequest::new("request:root", Vec::new())
        };
        crate::receive::operation_authority(
            ctx,
            record,
            sender,
            &root,
            &token,
            a.holder,
            Boundary::Dispatch,
            true,
        )?;
    }
    crate::receive::operation_authority(
        ctx,
        record,
        sender,
        &operation,
        &token,
        a.holder,
        Boundary::Dispatch,
        true,
    )
    .map(|_| ())
}
pub(crate) fn recheck_queued(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    entry: &crate::outbox::OutboxEntry,
) -> Result<()> {
    let Some(a) = recorded_attribution(
        ctx,
        entry.space,
        ctx.inner.device,
        IdempotencyKey(entry.id.0),
    )?
    else {
        return Ok(());
    };
    let a = a.statement;
    if ctx
        .tx
        .get::<bool>(REVOKED, a.principal.as_bytes())?
        .unwrap_or(false)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let operation = OperationRequest {
        space: Some(entry.space),
        thread: Some(entry.meta.thread),
        ..OperationRequest::new(a.operation, Vec::new())
    };
    crate::receive::operation_authority(
        ctx,
        record,
        &ctx.identity()?.certificate.statement,
        &operation,
        // The entry was queued with the capability its attribution was recorded for: a record
        // that has the one and not the other was damaged in storage, and is not a refusal of the
        // entry's authority.
        &presented(
            ctx,
            record,
            &entry.meta.kind,
            entry
                .meta
                .capability_ref
                .as_ref()
                .ok_or_else(|| crate::store::corrupt("queued delegate entry"))?,
            a.holder,
        )?,
        a.holder,
        Boundary::ToolCall,
        true,
    )
    .map(|_| ())
}
