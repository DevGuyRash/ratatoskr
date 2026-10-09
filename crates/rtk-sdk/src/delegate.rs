//! Delegate contexts for §10.6 and §17.4. Authorization remains in rtk-policy and runs
//! in the same endpoint transaction as the operation. Attribution is an authenticated,
//! sealed control preceding the attributed message, with the capability in its header.
use std::sync::Arc;

use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_policy::{Boundary, CapabilityToken, OperationRequest};
use rtk_proto::{CapabilityRef, ControlPayload, IdempotencyKey, Payload, Signed, Statement};
use rtk_types::{
    Generation, HasOutcome, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, ThreadId,
    WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::store::Tx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};

pub(crate) const CONTROL: &str = "rtk-sdk.on-behalf-of";
const ATTRIBUTION: &str = "delegate-attribution";
const RETRY: &str = "delegate-idempotency";
const REVOKED: &str = "delegate-revoked";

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
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            ctx.tx.put(REVOKED, principal.as_bytes(), &revoked)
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
            attribution(
                ctx.tx,
                message.space,
                held.header.statement.sender_device,
                held.header.statement.idempotency_key,
            )
            .map_err(SdkError::from)
        })
        .await
    }
}
impl DelegatedEndpoint {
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
        self.endpoint.reply(target, thread, text, None).await
    }
    pub async fn claim(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        generation: Generation,
    ) -> Result<OutboxId> {
        self.authorize(OperationRequest {
            space: Some(space),
            thread: Some(thread),
            ..OperationRequest::new("claim", Vec::new())
        })
        .await?;
        self.endpoint
            .claim(space, thread, request, generation)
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
        self.authorize(OperationRequest {
            space: Some(space),
            thread: Some(thread),
            ..OperationRequest::new("progress.send", Vec::new())
        })
        .await?;
        self.endpoint
            .send_result(space, thread, request, status, output)
            .await
    }
    /// Check authority immediately before a separate public service boundary (for example
    /// custodian use). It never substitutes for that service's own action-time checks.
    pub async fn authorize(&self, operation: OperationRequest) -> Result<()> {
        self.endpoint.run(move |ctx| require(ctx, &operation)).await
    }
}

pub(crate) fn require(ctx: &Ctx<'_>, operation: &OperationRequest) -> Result<()> {
    let delegate = ctx.delegate.as_ref().ok_or(Outcome::PolicyDenied)?;
    crate::recovery_evidence::require_ready(ctx)?;
    crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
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
    let record = crate::space::load(ctx.tx, operation.space.ok_or(Outcome::PolicyDenied)?)?;
    crate::space::require_sendable(&record)?;
    if delegate.bearer
        && !rtk_policy::link_grants_allowed(
            &ctx.inner.registry,
            &ctx.inner.registry.resolve(&operation.op).required_rights,
        )
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::receive::operation_authority(
        ctx,
        &record,
        &ctx.identity()?.certificate.statement,
        operation,
        &delegate.capability(),
        delegate.holder,
        Boundary::ToolCall,
        true,
    )
    .map_err(SdkError::from)
}

fn operation(compose: &Compose) -> Result<OperationRequest> {
    let op = match &compose.payload {
        Payload::Text(_) => "send",
        Payload::Progress(_)
            if compose
                .state_change
                .as_ref()
                .is_some_and(|(change, _)| *change == rtk_proto::StateChange::Claim) =>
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
        ..OperationRequest::new(op, rtk_codec::to_vec(&compose.payload)?)
    })
}

#[derive(Serialize, Deserialize)]
struct Retry {
    digest: [u8; 32],
    outbox: OutboxId,
}
fn retry_key(context: &DelegateContext) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(context.principal, context.request))?)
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
        ),
    )?)
}
/// Called before allocating an outbox ID. A retry is still authorized against current policy.
pub(crate) fn before(ctx: &Ctx<'_>, compose: &Compose) -> Result<Option<OutboxId>> {
    let Some(delegate) = &ctx.delegate else {
        return Ok(None);
    };
    require(ctx, &operation(compose)?)?;
    if let Payload::Result(result) = &compose.payload {
        let owner: Option<PrincipalId> = ctx.tx.get(
            "delegate-claim",
            &rtk_codec::to_vec(&(compose.space, result.request))?,
        )?;
        if owner != Some(delegate.principal) {
            return Err(Outcome::Fenced.into());
        }
    }
    if let Some(previous) = ctx.tx.get::<Retry>(RETRY, &retry_key(delegate)?)? {
        if previous.digest != digest(compose)? {
            return Err(Outcome::CasConflict.into());
        }
        return Ok(Some(previous.outbox));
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
    let capability = delegate.capability();
    if compose
        .state_change
        .as_ref()
        .is_some_and(|(change, _)| *change == rtk_proto::StateChange::Claim)
    {
        let request = compose
            .request
            .as_ref()
            .and_then(|r| r.parent.as_ref())
            .ok_or(Outcome::Malformed)?
            .0;
        ctx.tx.put(
            "delegate-claim",
            &rtk_codec::to_vec(&(compose.space, request))?,
            &delegate.principal,
        )?;
    }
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
    let signed = Signed::sign(attribution.clone(), ctx.inner.keys.signing())?;
    ctx.tx.put(
        ATTRIBUTION,
        &attribution_key(attribution.space, attribution.device, attribution.message)?,
        &signed,
    )?;
    ctx.tx.put(
        RETRY,
        &retry_key(&delegate)?,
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
pub(crate) fn attribution(
    tx: &Tx<'_>,
    space: SpaceId,
    device: rtk_types::DeviceId,
    message: IdempotencyKey,
) -> std::result::Result<Option<DelegateAttribution>, Outcome> {
    let key = attribution_key(space, device, message).map_err(|e| e.outcome())?;
    Ok(tx
        .get::<Signed<DelegateAttribution>>(ATTRIBUTION, &key)
        .map_err(|e| e.outcome())?
        .map(|s| s.statement))
}
pub(crate) fn receive(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let signed: Signed<DelegateAttribution> = rtk_codec::from_slice(bytes)?;
    let a = &signed.statement;
    if a.space != space || a.gateway != sender || a.operation.len() > 128 {
        return Err(Outcome::PolicyDenied.into());
    }
    signed.verify(&crate::facts::device_key(
        ctx.tx, ctx.now, sender, a.device,
    )?)?;
    let key = attribution_key(space, a.device, a.message)?;
    if ctx
        .tx
        .get::<Signed<DelegateAttribution>>(ATTRIBUTION, &key)?
        .is_some_and(|old| old != signed)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    ctx.tx.put(ATTRIBUTION, &key, &signed)
}
pub(crate) fn check_received(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    header: &rtk_proto::PublicHeader,
    sender: &rtk_proto::DeviceCertificate,
    payload: &Payload,
) -> std::result::Result<(), Outcome> {
    let Some(a) = attribution(ctx.tx, record.space, sender.device, header.idempotency_key)? else {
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
        return Err(Outcome::PolicyDenied);
    }
    let op = match payload {
        Payload::Text(_) => "send",
        Payload::Progress(_)
            if header.claimed_state_change == Some(rtk_proto::StateChange::Claim) =>
        {
            "claim"
        }
        Payload::Progress(_) | Payload::Result(_) => "progress.send",
        _ => return Err(Outcome::UnsupportedForReachClass),
    };
    if op != a.operation {
        return Err(Outcome::PolicyDenied);
    }
    if a.bearer
        && !rtk_policy::link_grants_allowed(
            &ctx.inner.registry,
            &ctx.inner.registry.resolve(op).required_rights,
        )
    {
        return Err(Outcome::PolicyDenied);
    }
    let operation = OperationRequest {
        space: Some(record.space),
        thread: Some(header.thread),
        ..OperationRequest::new(op, rtk_codec::to_vec(payload).map_err(|e| e.outcome())?)
    };
    crate::receive::operation_authority(
        ctx,
        record,
        sender,
        &operation,
        token,
        a.holder,
        Boundary::Dispatch,
        true,
    )
}
pub(crate) fn recheck_queued(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    entry: &crate::outbox::OutboxEntry,
) -> Result<()> {
    let Some(a) = attribution(
        ctx.tx,
        entry.space,
        ctx.inner.device,
        IdempotencyKey(entry.id.0),
    )
    .map_err(SdkError::from)?
    else {
        return Ok(());
    };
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
        entry
            .meta
            .capability_ref
            .as_ref()
            .ok_or(Outcome::PolicyDenied)?,
        a.holder,
        Boundary::ToolCall,
        true,
    )
    .map_err(SdkError::from)
}
