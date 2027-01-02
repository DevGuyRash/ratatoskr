//! Authority for WASM extension execution (PRD §16.4; spec 12 §16.4).
//!
//! An extension is driven by held, signed requests: the request for one of its operations, and
//! the separate `ext:grant:<capability>` requests that confer each capability. This module is
//! the only place that turns such a request into authority. It re-validates the held copy,
//! decides retention now, and verifies the sender's capability token for exactly that operation
//! and those arguments at the tool-call boundary, so a sender who no longer holds the matching
//! right confers nothing.
use crate::OutboxId;
use crate::endpoint::Ctx;
use crate::{Endpoint, Result, SdkError};
use rtk_policy::OperationRequest;
use rtk_proto::{ExtensionOrigin, Payload, ResultPayload, ResultStatus};
use rtk_types::{
    E3Stance, EffectClass, ExtensionKind, MessageRef, Outcome, PrincipalId, RegistrationId,
    RequestId, SpaceId, ThreadId,
};
use zeroize::Zeroizing;

const CONSUMED: &str = "extension-grant-consumed";
const INSTANCE: &str = "extension-instance";

/// A held, still-open request whose sender's authority has been verified now. Verification
/// consumes no approval; the executor's commit point does ([`Endpoint::authorize_tool`]).
pub struct VerifiedRequest {
    pub message: MessageRef,
    pub thread: ThreadId,
    pub requester: PrincipalId,
    pub operation: String,
    pub effect_class: EffectClass,
    pub e3_stance: E3Stance,
    pub arguments: Zeroizing<Vec<u8>>,
}

/// A refusal is a result, not a rollback: the retention decisions made on the way (a burn of
/// the held copy) are committed with it.
fn commit_refusal<T>(result: Result<T>) -> Result<Result<T>> {
    match result {
        Err(error @ SdkError::Outcome(_)) => Ok(Err(error)),
        Err(error) => Err(error),
        Ok(value) => Ok(Ok(value)),
    }
}

/// The extension that ran `request`, by the operation the request names (§16.2c).
pub(crate) fn origin_of(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<ExtensionOrigin>> {
    let held = crate::request::require(ctx.tx, space, request)?;
    let Some(message) = crate::receive::message(ctx.tx, space, held.message().seq)? else {
        return Ok(None);
    };
    let Payload::Request(asked) = crate::receive::held_body(ctx.tx, &message)?.payload else {
        return Ok(None);
    };
    Ok(asked.op.parse().ok().map(|operation| ExtensionOrigin {
        operation,
        module: None,
    }))
}

/// Verify `request` now. `starts` is the operation a grant is used for: what the grant's own chain
/// of requests forbids, the grant can't start either (§14.9).
fn verify(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    starts: Option<&(String, Vec<u8>)>,
) -> Result<VerifiedRequest> {
    crate::recovery_evidence::require_ready(ctx)?;
    crate::facts::require_fresh_in(ctx, space)?;
    let held = crate::request::require(ctx.tx, space, request)?;
    if held.history_only || held.result.is_some() || ctx.now >= held.deadline {
        return Err(Outcome::PolicyDenied.into());
    }
    // An invocation and each separate grant authorize new work, even if another attempt is unsettled.
    if crate::safety::asked_before(ctx, held.message())? {
        return Err(Outcome::EpochStale.into());
    }
    crate::safety::require_current(ctx, &held)?;
    let message = held.message();
    // Somebody who asked may have narrowed it, and this device may not have read that. What was
    // begun outside is settled all the same (§10.3).
    if crate::safety::may_be_constrained(ctx, message)?
        && matches!(
            crate::effect::begun(ctx, &held)?,
            crate::effect::Begun::Never
        )
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let record = crate::space::load(ctx.tx, space)?;
    if crate::dispatch::automation_paused(ctx, &record)?
        || crate::andon::on_own_work(ctx, space)?.stop_execution
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::dispatch::retention_gate(ctx, message)?.map_err(SdkError::Outcome)?;
    let validated =
        crate::dispatch::revalidated(ctx, &record, message)?.map_err(SdkError::Outcome)?;
    let Payload::Request(payload) = &validated.body().payload else {
        return Err(Outcome::PolicyDenied.into());
    };
    let sender = crate::receive::message(ctx.tx, space, message.seq)?
        .and_then(|held| held.sender_certificate)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let sequenced_at = validated.annotation().statement.delivered_at;
    crate::receive::no_earlier_than(ctx, sequenced_at, |ctx| {
        crate::receive::authority(
            ctx,
            &record,
            &validated.header().statement,
            &sender,
            (&payload.op, &payload.args),
            rtk_policy::Boundary::ToolCall,
            &[],
        )
    })?;
    if let Some((op, args)) = starts {
        let member = crate::posture::current(
            ctx.tx,
            &ctx.inner.trust,
            (sender.principal, sender.device),
            ctx.now,
        )?
        .map(|posture| posture.declaration);
        let started = OperationRequest {
            space: Some(space),
            thread: Some(held.header.statement.thread),
            ..OperationRequest::new(op.clone(), args.clone())
        };
        if !crate::safety::constraints(ctx, space, request)?.permits(
            &started,
            member.as_ref(),
            ctx.inner.registry.resolve(op).effect_class,
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    crate::approval::plan(ctx, &record, &held, &payload.op, &payload.args)?;
    let descriptor = ctx.inner.registry.resolve(&payload.op);
    if !crate::arguments::fit(&ctx.inner.registry, &payload.op, &payload.args) {
        return Err(Outcome::Malformed.into());
    }
    Ok(VerifiedRequest {
        message,
        thread: held.header.statement.thread,
        requester: held.requester,
        operation: payload.op.clone(),
        effect_class: descriptor.effect_class,
        e3_stance: descriptor.e3_stance,
        arguments: Zeroizing::new(payload.args.clone()),
    })
}

impl crate::EffectRunner {
    /// A runner whose results say that they are what `origin`'s call brought back (§16.2c).
    pub fn for_extension(endpoint: Endpoint, origin: ExtensionOrigin) -> Self {
        let mut runner = Self::new(endpoint);
        runner.made_by = Some(origin);
        runner
    }

    /// Whether the journal proves that the latest attempt at the effect of `request` never left
    /// this device.
    pub async fn last_never_left(&self, space: SpaceId, request: RequestId) -> Result<bool> {
        self.never_left(space, request).await
    }
}

impl Endpoint {
    /// Re-authorize a held request now, without executing it, and return what an executor of
    /// it may use: the sender, the operation and its exact arguments (PRD §6.4, §16.4).
    pub async fn verified_request(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<VerifiedRequest> {
        self.run_changed(move |ctx| commit_refusal(verify(ctx, space, request, None)))
            .await?
    }

    /// [`Self::verified_request`] of the grant `grant`, which starts `operation` with `arguments`.
    pub async fn verified_grant(
        &self,
        space: SpaceId,
        grant: RequestId,
        operation: Option<(String, Vec<u8>)>,
    ) -> Result<VerifiedRequest> {
        self.run_changed(move |ctx| commit_refusal(verify(ctx, space, grant, operation.as_ref())))
            .await?
    }

    /// Close a claimed request with what the extension `origin` made of it. Its readers see the
    /// extension's name and the lowest trust floor (§16.2c).
    pub async fn send_extension_result(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        origin: ExtensionOrigin,
        output: Vec<u8>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::ops::queue_result(
                ctx,
                space,
                thread,
                ResultPayload {
                    request,
                    status: ResultStatus::Completed,
                    output,
                    possible_duplicates: 0,
                    output_unavailable: false,
                },
                None,
                None,
                Some(origin),
            )
        })
        .await
    }

    /// Send what a module emitted under one of its declared kinds as a message of that kind (§6.1),
    /// to whoever takes part in the request it came of. Queued once for each `key`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_extension_message(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        origin: ExtensionOrigin,
        kind: ExtensionKind,
        body: Vec<u8>,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::outbox::submit_idempotent(ctx, space, key, intent, |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                let mut compose =
                    crate::Compose::new(space, thread, Payload::Extension { kind, body });
                compose.audience = held.audience();
                compose.derived_from.insert(held.message());
                compose.extension = Some(origin);
                crate::outbox::queue(ctx, compose)
            })
        })
        .await
    }

    /// Spend a one-invocation grant on `invocation`, durably and at most once: a grant bound to
    /// one request can authorize that request's execution once, even if the first execution
    /// trapped or the process restarted (PRD §16.4).
    pub async fn consume_extension_grant(
        &self,
        space: SpaceId,
        grant: RequestId,
        invocation: RequestId,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let key = crate::request::key(space, grant);
            if ctx.tx.exists(CONSUMED, &key)? {
                return Err(Outcome::PolicyDenied.into());
            }
            ctx.tx.put(CONSUMED, &key, &invocation)
        })
        .await
    }
}

fn instance_key(space: SpaceId, instance: RegistrationId) -> Vec<u8> {
    [space.as_bytes().as_slice(), instance.as_bytes()].concat()
}

impl Endpoint {
    /// The daemon's durable record of one extension instance: its generation, its committed
    /// state and the destinations it declared. The bytes are opaque here and sit in the
    /// endpoint database's secret column, because the state may hold plaintext.
    pub async fn extension_record(
        &self,
        space: SpaceId,
        instance: RegistrationId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.run(move |ctx| ctx.tx.get_secret(INSTANCE, &instance_key(space, instance)))
            .await
    }

    /// Every extension instance this endpoint holds a record for, so that what a previous
    /// process left behind can be retired whatever the operator provisions now.
    pub async fn extension_instances(&self) -> Result<Vec<(SpaceId, RegistrationId)>> {
        self.run(move |ctx| {
            ctx.tx
                .scan::<()>(INSTANCE, &[])?
                .into_iter()
                .map(|(key, ())| match (key.get(..16), key.get(16..)) {
                    (Some(space), Some(instance)) => Ok((
                        SpaceId::from_bytes(space.try_into().map_err(|_| Outcome::Malformed)?),
                        RegistrationId::from_bytes(
                            instance.try_into().map_err(|_| Outcome::Malformed)?,
                        ),
                    )),
                    _ => Err(Outcome::Malformed.into()),
                })
                .collect()
        })
        .await
    }

    /// Replace the record of one extension instance.
    pub async fn store_extension_record(
        &self,
        space: SpaceId,
        instance: RegistrationId,
        record: Zeroizing<Vec<u8>>,
    ) -> Result<()> {
        self.run(move |ctx| {
            ctx.tx
                .put_with_secret(INSTANCE, &instance_key(space, instance), &(), Some(&record))
        })
        .await
    }
}

impl Endpoint {
    /// Operator action: whether somebody behind this endpoint carries out `operation` for others.
    /// While somebody does, it is on the consent policy's list like those of
    /// [`Self::allow_operations`]. Once nobody does, a request for it is answered
    /// `capability-absent`: no choice about its sender refused it.
    pub async fn offer_operation(&self, operation: String, offered: bool) -> Result<()> {
        let name = operation.clone();
        let settled = self
            .run(move |ctx| {
                let (_, policy) = crate::ops::consent_config(ctx.tx)?;
                let listed =
                    policy.is_some_and(|policy| policy.operation_allow_list.contains(&name));
                Ok(listed == offered && withdrawn(ctx.tx, &name)? != offered)
            })
            .await?;
        if settled {
            return Ok(());
        }
        self.run_changed(move |ctx| {
            crate::consent::changing(ctx)?;
            let (_, policy) = crate::ops::consent_config(ctx.tx)?;
            let mut policy = policy.unwrap_or_default();
            let kind = crate::store::kind::SINGLETON;
            let mut gone: std::collections::BTreeSet<String> = ctx
                .tx
                .get(kind, crate::ops::WITHDRAWN_OPERATIONS)?
                .unwrap_or_default();
            if offered {
                gone.remove(&operation);
                policy.operation_allow_list.insert(operation);
            } else {
                policy.operation_allow_list.remove(&operation);
                gone.insert(operation);
            }
            ctx.tx.put(kind, crate::ops::WITHDRAWN_OPERATIONS, &gone)?;
            ctx.tx.put(kind, crate::ops::AGENT_POLICY, &policy)
        })
        .await
    }

    /// Operator action: let this endpoint's executor dispatch `operations`, keeping everything
    /// else in its consent policy. Provisioning an extension module is that decision for the
    /// module's operations and for the grants that confer its capabilities (PRD §12.9, §16.4).
    pub async fn allow_operations(
        &self,
        operations: std::collections::BTreeSet<String>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            crate::consent::changing(ctx)?;
            let (_, policy) = crate::ops::consent_config(ctx.tx)?;
            let mut policy = policy.unwrap_or_default();
            policy.operation_allow_list.extend(operations);
            ctx.tx.put(
                crate::store::kind::SINGLETON,
                crate::ops::AGENT_POLICY,
                &policy,
            )
        })
        .await
    }
}

/// Whether the operator said that nobody here carries out `operation` any more.
pub(crate) fn withdrawn(tx: &crate::store::Tx<'_>, operation: &str) -> Result<bool> {
    Ok(tx
        .get::<std::collections::BTreeSet<String>>(
            crate::store::kind::SINGLETON,
            crate::ops::WITHDRAWN_OPERATIONS,
        )?
        .is_some_and(|gone| gone.contains(operation)))
}
