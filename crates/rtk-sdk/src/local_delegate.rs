//! PRD §12.5: the D1 and D2 delegates of this endpoint. The endpoint keeps each delegate's scope,
//! mints the short-lived capability every operation runs under, and hands out only plaintext of
//! the named threads. The process that serves the delegate decides its class from the isolation
//! it built, authenticates it, and ends it.
use rtk_env::log::{Step, note};
use std::collections::BTreeSet;

use rtk_crypto::VerifyingKey;
use rtk_policy::{CapabilityToken, OperationRequest, Right};
use rtk_types::{
    DelegateClass, DurationMs, Kind, MessageRef, Outcome, PrincipalId, RequestId, SecretHandleId,
    Seq, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Deserializer, Serialize};

use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{DelegateContext, DelegatedEndpoint, Endpoint, Result};

const RECORD: &str = "local-delegate";
/// How long an ended delegate stays listed, so that its messages can still be explained.
const KEPT: DurationMs = DurationMs::from_days(30);
const MAX_THREADS: usize = 64;
const MAX_RIGHTS: usize = 32;
const MAX_SECRETS: usize = 32;
/// What one use of a secret takes: the use, and the request that journals it.
const SECRET_USE: [&str; 2] = ["secret:use", "request:root"];
/// A delegate is short-lived, like every other authority that is handed on (§3.9). A longer-lived
/// subagent is a member.
const MAX_LIFE: DurationMs = DurationMs::from_hours(24);

/// What a parent hands to a delegate: threads of one space, rights in them, and secrets of that
/// space it may have used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DelegateScope {
    pub space: SpaceId,
    pub threads: BTreeSet<ThreadId>,
    pub rights: BTreeSet<Right>,
    pub expires: Timestamp,
    /// Handles it may name. The parent's gate and custodian carry each use out, and the delegate
    /// is not given the value (§12.5). Omitted where there are none, which keeps the encoding stored
    /// scopes had before they could name one.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub secrets: BTreeSet<SecretHandleId>,
}

impl<'de> Deserialize<'de> for DelegateScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            space: SpaceId,
            threads: BTreeSet<ThreadId>,
            rights: BTreeSet<Right>,
            expires: Timestamp,
            #[serde(default)]
            secrets: rtk_proto::compat::Newer<BTreeSet<SecretHandleId>>,
        }
        let fields: Fields = rtk_proto::compat::fields(deserializer)?;
        Ok(Self {
            space: fields.space,
            threads: fields.threads,
            rights: fields.rights,
            expires: fields.expires,
            secrets: fields.secrets.0,
        })
    }
}

/// Why a delegate can no longer act.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelegateEnd {
    /// Its process exited.
    Exited,
    Expired,
    /// The parent revoked it. What it had queued is refused too.
    Revoked,
    /// The daemon that served it stopped.
    Stopped,
    /// Work was stopped in its space, and the daemon ended its program (§14.5).
    Halted,
}

/// A delegate of this endpoint. It is named after the key it signs with, so nobody can pass one
/// delegate off as another or as a member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDelegate {
    pub principal: PrincipalId,
    pub holder: VerifyingKey,
    pub class: DelegateClass,
    pub scope: DelegateScope,
    pub created: Timestamp,
    pub ended: Option<(DelegateEnd, Timestamp)>,
}

/// The name of the delegate that signs with `holder`.
pub fn delegate_principal(holder: &VerifyingKey) -> Result<PrincipalId> {
    let digest = rtk_proto::tagged_digest("ratatoskr.local-delegate/1", &holder.to_bytes())?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(PrincipalId::from_bytes(id))
}

/// Keep whole-list replacements and refreshes consistent with the parent's records.
pub(crate) fn reconcile(
    ctx: &Ctx<'_>,
    declaration: &mut rtk_labels::EgressDeclaration,
) -> Result<()> {
    let destinations = &mut declaration.destinations;
    for (_, delegate) in ctx.tx.scan::<LocalDelegate>(RECORD, &[])? {
        if delegate.scope.space != declaration.space {
            continue;
        }
        let destination =
            crate::gateway_inventory::delegate_destination(delegate.principal, delegate.class)?;
        let live = delegate.ended.is_none() && ctx.now < delegate.scope.expires;
        let found = destinations.iter().position(|d| d.id == destination.id);
        if found.is_some() == live {
            continue;
        }
        if let Some(index) = found {
            destinations.remove(index);
        } else {
            destinations.push(destination);
        }
    }
    Ok(())
}

fn load(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<LocalDelegate> {
    ctx.tx
        .get(RECORD, principal.as_bytes())?
        .ok_or_else(|| Outcome::NotFound.into())
}

/// Whether `op` is a use of a secret by a delegate of this endpoint that was handed some and can
/// still act. Which secret it is was decided when its capability was minted.
pub(crate) fn may_use_secrets(ctx: &Ctx<'_>, principal: PrincipalId, op: &str) -> Result<bool> {
    if op != "secret.use" {
        return Ok(false);
    }
    let delegate: Option<LocalDelegate> = ctx.tx.get(RECORD, principal.as_bytes())?;
    Ok(delegate.is_some_and(|delegate| {
        delegate.ended.is_none()
            && ctx.now < delegate.scope.expires
            && !delegate.scope.secrets.is_empty()
    }))
}

/// The scope is refused, never narrowed: every right must be this endpoint's own now, in a space
/// and in threads it has.
fn check_scope(ctx: &Ctx<'_>, scope: &DelegateScope) -> Result<()> {
    if scope.threads.is_empty()
        || scope.threads.len() > MAX_THREADS
        || scope.rights.is_empty()
        || scope.rights.len() > MAX_RIGHTS
        || scope.secrets.len() > MAX_SECRETS
    {
        return Err(Outcome::Malformed.into());
    }
    if scope.expires <= ctx.now {
        return Err(Outcome::PolicyDenied.into());
    }
    if scope.expires > ctx.now.saturating_add(MAX_LIFE) {
        return Err(Outcome::BoundViolated {
            parameter: rtk_types::Param::CapabilityTokenLifetime,
        }
        .into());
    }
    // A delegate gets single secrets by their handles, and never a right over the parent's others.
    if scope
        .rights
        .iter()
        .any(|right| right.as_str().starts_with("secret"))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::recovery_evidence::require_ready(ctx)?;
    crate::facts::require_fresh_in(ctx, scope.space)?;
    let record = crate::space::load(ctx.tx, scope.space)?;
    crate::space::require_sendable(&record)?;
    let me = ctx.principal()?;
    let using = if scope.secrets.is_empty() {
        BTreeSet::new()
    } else {
        secret_use_rights()?
    };
    for right in scope.rights.union(&using) {
        if !crate::authority::may(ctx, &record, me, right)? {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    for thread in &scope.threads {
        if !crate::space::knows_thread(ctx.tx, &record, *thread)? {
            return Err(Outcome::NotFound.into());
        }
    }
    Ok(())
}

fn secret_use_rights() -> Result<BTreeSet<Right>> {
    SECRET_USE
        .into_iter()
        .map(|right| Right::new(right).map_err(Into::into))
        .collect()
}

/// A capability for `rights` in the delegate's threads, bound to its key and never outliving it.
fn capability(
    ctx: &mut Ctx<'_>,
    delegate: &LocalDelegate,
    rights: BTreeSet<Right>,
) -> Result<CapabilityToken> {
    let scope = &delegate.scope;
    let record = crate::space::load(ctx.tx, scope.space)?;
    let constraints = crate::authority::constraints_on(&record, ctx.principal()?, ctx.now);
    let (token, _) = crate::capability::mint(
        ctx,
        &record,
        crate::capability::Mint {
            holder: delegate.holder,
            rights,
            expires: scope
                .expires
                .min(ctx.now.saturating_add(ctx.bounds()?.longest_token(true))),
            threads: scope.threads.clone(),
            constraints,
        },
    )?;
    Ok(token)
}

impl Endpoint {
    /// A gateway journals this one use under its own key for an authenticated GD.
    /// Its bearer is never upgraded or handed the internal capability (§12.5, §13.5).
    #[cfg(feature = "gateway")]
    pub(crate) async fn gateway_use_request(
        &self,
        principal: PrincipalId,
        scope: DelegateScope,
        handle: SecretHandleId,
        request: RequestId,
    ) -> Result<DelegatedEndpoint> {
        let context = self
            .run(move |ctx| {
                if !scope.secrets.contains(&handle) {
                    return Err(Outcome::NotFound.into());
                }
                check_scope(ctx, &scope)?;
                let delegate = LocalDelegate {
                    principal,
                    holder: ctx.inner.keys().verifying_key(),
                    class: DelegateClass::Gd,
                    scope,
                    created: ctx.now,
                    ended: None,
                };
                let token = capability(ctx, &delegate, secret_use_rights()?)?;
                let mut context =
                    DelegateContext::new(principal, token, delegate.holder, false, request);
                context.gateway_use = true;
                Ok(context)
            })
            .await?;
        Ok(self.delegate(context))
    }

    /// Record a delegate of `class` that signs with `holder`.
    pub async fn create_local_delegate(
        &self,
        holder: VerifyingKey,
        class: DelegateClass,
        scope: DelegateScope,
    ) -> Result<LocalDelegate> {
        self.create_declared_delegate(holder, class, scope)
            .await
            .map(|(delegate, _)| delegate)
    }

    /// Record a delegate and queue its disclosure atomically. Wait for any returned
    /// publication before handing the delegate its credential.
    pub async fn create_declared_delegate(
        &self,
        holder: VerifyingKey,
        class: DelegateClass,
        scope: DelegateScope,
    ) -> Result<(LocalDelegate, Option<crate::OutboxId>)> {
        self.run_changed(move |ctx| {
            check_scope(ctx, &scope)?;
            let oldest =
                Timestamp::from_millis(ctx.now.as_millis().saturating_sub(KEPT.as_millis()));
            for (key, old) in ctx.tx.scan::<LocalDelegate>(RECORD, &[])? {
                if old.ended.is_some_and(|(_, at)| at < oldest) {
                    ctx.tx.delete(RECORD, &key)?;
                }
            }
            let delegate = LocalDelegate {
                principal: delegate_principal(&holder)?,
                holder,
                class,
                scope,
                created: ctx.now,
                ended: None,
            };
            if ctx.tx.exists(RECORD, delegate.principal.as_bytes())? {
                return Err(Outcome::CasConflict.into());
            }
            // A member's first capability also certifies its issuing key to the space.
            capability(ctx, &delegate, delegate.scope.rights.clone())?;
            ctx.tx
                .put(RECORD, delegate.principal.as_bytes(), &delegate)?;
            let publication = crate::gateway_inventory::edit_delegate(
                ctx,
                delegate.scope.space,
                delegate.principal,
                class,
                true,
            )?;
            Ok((delegate, publication))
        })
        .await
    }

    /// Whether this endpoint could hand out `scope` now.
    pub async fn check_delegate_scope(&self, scope: DelegateScope) -> Result<()> {
        self.run(move |ctx| check_scope(ctx, &scope)).await
    }

    /// Recheck the record and authority after waiting for its announcement.
    pub async fn check_local_delegate(&self, principal: PrincipalId) -> Result<()> {
        self.run(move |ctx| {
            let delegate = load(ctx, principal)?;
            if delegate.ended.is_some() {
                return Err(Outcome::PolicyDenied.into());
            }
            check_scope(ctx, &delegate.scope)
        })
        .await
    }

    /// Every delegate still remembered, the newest first.
    pub async fn local_delegates(&self) -> Result<Vec<LocalDelegate>> {
        self.run(|ctx| {
            let mut all: Vec<LocalDelegate> = ctx
                .tx
                .scan(RECORD, &[])?
                .into_iter()
                .map(|(_, delegate)| delegate)
                .collect();
            all.sort_by_key(|delegate| std::cmp::Reverse(delegate.created));
            Ok(all)
        })
        .await
    }

    /// End a delegate. An ended one stays ended for the first reason, except that a parent can
    /// still revoke what an exited or expired delegate left in the outbox.
    pub async fn end_local_delegate(
        &self,
        principal: PrincipalId,
        reason: DelegateEnd,
    ) -> Result<LocalDelegate> {
        let ended = self
            .run_changed(move |ctx| {
                let mut delegate = load(ctx, principal)?;
                if reason == DelegateEnd::Revoked {
                    crate::delegate::hold(ctx, principal)?;
                }
                if delegate.ended.is_none() || reason == DelegateEnd::Revoked {
                    delegate.ended = Some((reason, ctx.now));
                    ctx.tx.put(RECORD, principal.as_bytes(), &delegate)?;
                }
                Ok(delegate)
            })
            .await?;
        // Revocation must survive loss of publication authority or a full outbox.
        let space = ended.scope.space;
        let class = ended.class;
        if let Err(error) = self
            .run_changed(move |ctx| {
                crate::gateway_inventory::edit_delegate(ctx, space, principal, class, false)
            })
            .await
        {
            note!(
                Warn,
                Step::Operator,
                "the delegate ended here, but its declaration could not be withdrawn",
                principal,
                space,
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
        Ok(ended)
    }

    /// This endpoint acting for a live delegate of its own, under a capability for that
    /// delegate's scope. `request` identifies the logical operation: a repeated one is not
    /// carried out twice.
    pub async fn as_local_delegate(
        &self,
        principal: PrincipalId,
        request: RequestId,
    ) -> Result<DelegatedEndpoint> {
        self.local_delegate_for(principal, None, request).await
    }

    /// This endpoint asking for one use of `secret` for a live delegate that was handed it. The
    /// capability covers that use and its request, and nothing the delegate can do besides.
    pub async fn as_local_delegate_using(
        &self,
        principal: PrincipalId,
        secret: SecretHandleId,
        request: RequestId,
    ) -> Result<DelegatedEndpoint> {
        self.local_delegate_for(principal, Some(secret), request)
            .await
    }

    async fn local_delegate_for(
        &self,
        principal: PrincipalId,
        secret: Option<SecretHandleId>,
        request: RequestId,
    ) -> Result<DelegatedEndpoint> {
        let context = self
            .run(move |ctx| {
                let delegate = load(ctx, principal)?;
                if delegate.ended.is_some() || delegate.scope.expires <= ctx.now {
                    return Err(Outcome::PolicyDenied.into());
                }
                let rights = match secret {
                    None => delegate.scope.rights.clone(),
                    Some(secret) if delegate.scope.secrets.contains(&secret) => {
                        secret_use_rights()?
                    }
                    Some(_) => return Err(Outcome::NotFound.into()),
                };
                let token = capability(ctx, &delegate, rights)?;
                Ok(DelegateContext::new(
                    principal,
                    token,
                    delegate.holder,
                    false,
                    request,
                ))
            })
            .await?;
        Ok(self.delegate(context))
    }
}

fn read_operation(space: SpaceId, thread: ThreadId) -> OperationRequest {
    OperationRequest {
        space: Some(space),
        thread: Some(thread),
        ..OperationRequest::new(crate::GATEWAY_READ, Vec::new())
    }
}

impl DelegatedEndpoint {
    /// A message of a thread the delegate may read. Everything else is `not-found`, whether or
    /// not it exists.
    #[cfg(feature = "surface")]
    pub async fn message_view(&self, message: MessageRef) -> Result<rtk_api::dto::MessageView> {
        let read = self
            .endpoint
            .run(move |ctx| {
                let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                    .filter(|held| held.reference() == message)
                    .ok_or(Outcome::NotFound)?;
                let thread = held.header.statement.thread;
                crate::delegate::require(ctx, &read_operation(message.space, thread))?;
                if held.header.statement.kind == Kind::Control {
                    return Err(Outcome::NotFound.into());
                }
                // The retention gate's own burn is committed with a refusal.
                crate::surface::local_view(ctx, message)
            })
            .await?;
        // Reading changes nothing a watcher waits for; a burn it caused does.
        if read.is_err() {
            self.endpoint.notify();
        }
        read.map_err(Into::into)
    }

    /// The next messages of `threads` after `after` that somebody else wrote, the parent
    /// included, with the position a later call continues from.
    pub async fn thread_page(
        &self,
        space: SpaceId,
        threads: BTreeSet<ThreadId>,
        after: Seq,
        limit: usize,
    ) -> Result<(Vec<MessageRef>, Seq)> {
        if limit == 0 || limit > 128 {
            return Err(Outcome::Malformed.into());
        }
        self.endpoint
            .run(move |ctx| {
                for thread in &threads {
                    crate::delegate::require(ctx, &read_operation(space, *thread))?;
                }
                let me = ctx
                    .delegate
                    .as_ref()
                    .ok_or(Outcome::PolicyDenied)?
                    .principal();
                let mut page = Vec::new();
                let mut cursor = after;
                loop {
                    let rows = ctx.tx.scan_after::<crate::receive::MessageRecord>(
                        kind::MESSAGE,
                        space.as_bytes(),
                        Some(&crate::store::seq_key(space, cursor)),
                        128,
                    )?;
                    let last = rows.len() < 128;
                    for (_, held) in rows {
                        let header = &held.header.statement;
                        cursor = held.reference().seq;
                        if !threads.contains(&header.thread)
                            || header.kind == Kind::Control
                            || crate::delegate::recorded_attribution(
                                ctx,
                                space,
                                header.sender_device,
                                header.idempotency_key,
                            )?
                            .is_some_and(|signed| signed.statement.principal == me)
                        {
                            continue;
                        }
                        page.push(held.reference());
                        if page.len() == limit {
                            return Ok((page, cursor));
                        }
                    }
                    if last {
                        return Ok((page, cursor));
                    }
                }
            })
            .await
    }
}
