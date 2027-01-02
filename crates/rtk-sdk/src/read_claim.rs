//! Broker-serialized, principal-wide read grants (§8.4). The broker records the attempted ordinal
//! before returning its signed grant. A device that lost the answer asks with the same receipt and
//! gets the same grant, until another device's view was recorded after it.
use crate::endpoint::{Ctx, Endpoint};
use crate::store::{kind, seq_key};
use crate::{InboxState, Result, SdkError};
pub use rtk_broker::read_claim::{ReadClaimGrant, ReadClaimRequest};
use rtk_proto::{Receipt, ReceiptKind, ReceiptSubject, Signed};
use rtk_retention::copy::ReadClaims;
use rtk_types::{HasOutcome, MessageRef, Outcome, WakeTier};

const INTENT: &str = "read-intent";
const GRANT: &str = "read-grant";

pub(crate) fn take(ctx: &Ctx<'_>, message: MessageRef) -> Result<Option<ReadClaimGrant>> {
    let key = seq_key(message.space, message.seq);
    let grant = ctx.tx.get::<ReadClaimGrant>(GRANT, &key)?;
    if let Some(grant) = &grant {
        grant
            .receipt
            .verify(&crate::evidence::historical_signer(
                ctx,
                ctx.inner.device,
                &grant.receipt,
            )?)
            .map_err(|_| crate::store::corrupt("read grant receipt"))?;
    }
    if grant.is_some() {
        ctx.tx.delete(GRANT, &key)?;
        ctx.tx.delete(INTENT, &key)?;
    }
    Ok(grant)
}
impl Endpoint {
    /// Prepare the exact receipt a broker claim service must serialize for this principal.
    pub async fn request_read_claim(&self, message: MessageRef) -> Result<ReadClaimRequest> {
        self.read_claim_for(message, WakeTier::A).await
    }

    async fn read_claim_for(
        &self,
        message: MessageRef,
        tier: WakeTier,
    ) -> Result<ReadClaimRequest> {
        self.run(move |ctx| {
            let route = crate::succession::retention_route(ctx.tx, message)?;
            crate::succession::require_ready(ctx, route)?;
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            if held.reference() != message || !held.header.statement.burn_class.is_per_principal() {
                return Err(Outcome::PolicyDenied.into());
            }
            let record = crate::space::load(ctx.tx, message.space)?;
            crate::dispatch::revalidated(ctx, &record, message)?.map_err(SdkError::Outcome)?;
            // A view is not counted for a refusal this device already knows. A grant in hand means
            // it was counted.
            if ctx
                .tx
                .exists(kind::CO_DEVICES, &seq_key(message.space, message.seq))?
                && !ctx.tx.exists(GRANT, &seq_key(message.space, message.seq))?
                && let Err(outcome) = crate::dispatch::claimable(ctx, message)?
            {
                return Err(outcome.into());
            }
            // An intent that is still here was never used: its grant, if any, was lost on the
            // way. Asking with the same receipt returns that grant instead of losing the view.
            let key = seq_key(message.space, message.seq);
            let receipt = match ctx.tx.get(INTENT, &key)? {
                Some(receipt) => receipt,
                None => {
                    let receipt = crate::activation::dispatch_receipt(
                        ctx,
                        ReceiptKind::DispatchAttempted,
                        message,
                        tier,
                    )?;
                    ctx.tx.put(INTENT, &key, &receipt)?;
                    receipt
                }
            };
            Ok(ReadClaimRequest {
                principal: ctx.principal()?,
                receipt,
            })
        })
        .await
    }
    /// Install a broker grant only for this process's outstanding intent. A grant can be
    /// consumed once; replay, a different device, or a different message cannot authorize a view.
    pub async fn apply_read_claim(&self, signed: Signed<ReadClaimGrant>) -> Result<()> {
        self.run_changed(move |ctx| {
            let route =
                crate::succession::retention_route(ctx.tx, signed.statement.prior.target())?;
            crate::succession::require_ready(ctx, route)?;
            let space = signed.statement.prior.target().space;
            let grant = signed
                .verify(&crate::succession::retention_key(ctx, space)?)?
                .clone();
            let message = grant.prior.target();
            let key = seq_key(message.space, message.seq);
            let intent: Option<Signed<Receipt>> = ctx.tx.get(INTENT, &key)?;
            if let Some(intent) = &intent {
                intent
                    .verify(&crate::evidence::historical_signer(
                        ctx,
                        ctx.inner.device,
                        intent,
                    )?)
                    .map_err(|_| crate::store::corrupt("read intent"))?;
            }
            if grant.prior.principal() != ctx.principal()?
                || intent.as_ref() != Some(&grant.receipt)
                || grant.receipt.statement.subject() != &ReceiptSubject::Message(message)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(previous) = ctx.tx.get::<ReadClaims>(kind::CLAIM, &key)?
                && previous.attempts() > grant.prior.attempts()
            {
                return Err(Outcome::TargetBurned.into());
            }
            let mut prior = checked_views(ctx, message, grant.prior.views())?;
            prior.claim(ctx.inner.device)?;
            if prior != grant.prior {
                return Err(Outcome::PolicyDenied.into());
            }
            // Verify that the granted state can produce exactly this endpoint's one permit.
            grant.prior.clone().record_attempt(
                &grant.receipt,
                &crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?,
            )?;
            ctx.tx.put(GRANT, &key, &grant)?;
            if let Some(mut entry) = crate::dispatch::inbox_entry(ctx.tx, message)?
                && entry.state == InboxState::Held(Outcome::CapabilityAbsent)
            {
                entry.state = InboxState::Pending;
                crate::dispatch::store_entry(ctx.tx, &entry)?;
            }
            Ok(())
        })
        .await
    }
}

impl Endpoint {
    /// Whether the broker must grant or confirm a view before showing text (§8.4).
    pub async fn view_shared(&self, message: MessageRef) -> Result<bool> {
        self.run(move |ctx| {
            ctx.tx
                .exists(kind::CO_DEVICES, &seq_key(message.space, message.seq))
        })
        .await
    }

    /// Each chunk request itself checks the open attempt under the broker fence.
    pub(crate) async fn needs_file_claim(&self, message: MessageRef) -> Result<bool> {
        self.run(move |ctx| {
            let key = seq_key(message.space, message.seq);
            Ok(ctx.tx.exists(kind::CO_DEVICES, &key)?
                && !ctx.tx.exists(GRANT, &key)?
                && !ctx
                    .tx
                    .get::<ReadClaims>(kind::CLAIM, &key)?
                    .is_some_and(|claims| claims.open_for(ctx.inner.device)))
        })
        .await
    }
}

impl crate::BrokerClient {
    /// Obtain the broker's claim for one view of `message` where this principal's devices share
    /// the count (§8.4). Nothing is shown yet: the view itself still records its attempt. A
    /// refusal says every view was taken, so this device's copy burns with them (§8.5).
    pub async fn claim_view(&self, message: MessageRef) -> Result<()> {
        self.claim_view_for(message, WakeTier::A).await
    }

    pub(crate) async fn claim_view_for(&self, message: MessageRef, tier: WakeTier) -> Result<()> {
        if !self.endpoint.view_shared(message).await? {
            return Ok(());
        }
        // Text after a file, or after an unused grant, has no chunk fetch to
        // check that a sibling device hasn't already replaced this attempt.
        let existing = self
            .endpoint
            .run(move |ctx| {
                let key = seq_key(message.space, message.seq);
                let receipt = match ctx.tx.get::<ReadClaimGrant>(GRANT, &key)? {
                    Some(grant) => Some(grant.receipt),
                    None => ctx
                        .tx
                        .get::<ReadClaims>(kind::CLAIM, &key)?
                        .filter(|claims| claims.open_for(ctx.inner.device))
                        .and_then(|claims| claims.views().last().cloned()),
                };
                let principal = ctx.principal()?;
                Ok(receipt.map(|receipt| ReadClaimRequest { principal, receipt }))
            })
            .await?;
        if let Some(request) = existing {
            // Reissue the identical receipt only. A conflict cannot start another attempt.
            return self.ask_view(message, request, true).await;
        }
        match self.claim_once(message, tier).await {
            // The receipt this device kept was overtaken by a view on another one.
            Err(error) if error.outcome() == Outcome::CasConflict => {
                self.claim_once(message, tier).await
            }
            answer => answer,
        }
    }

    async fn claim_once(&self, message: MessageRef, tier: WakeTier) -> Result<()> {
        let request = self.endpoint.read_claim_for(message, tier).await?;
        self.ask_view(message, request, false).await
    }

    async fn ask_view(
        &self,
        message: MessageRef,
        request: ReadClaimRequest,
        confirming: bool,
    ) -> Result<()> {
        let asked = request.receipt.clone();
        let answer = self
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                rtk_broker::read_claim::CLAIM_WITH_EVIDENCE.into(),
                request,
            )
            .await;
        let error = match answer {
            Ok(frame) => {
                let grant: Signed<ReadClaimGrant> = rtk_codec::from_slice(&frame.body)?;
                if grant.statement.prior.target() != message {
                    return Err(Outcome::PolicyDenied.into());
                }
                if grant.statement.receipt == asked {
                    if confirming {
                        return self
                            .endpoint
                            .run(move |ctx| {
                                let grant = grant.verify(&crate::succession::retention_key(
                                    ctx,
                                    message.space,
                                )?)?;
                                if grant.prior.principal() != ctx.principal()? {
                                    return Err(Outcome::TargetMismatch.into());
                                }
                                rtk_env::log::note!(
                                    Debug,
                                    rtk_env::log::Step::Delivery,
                                    "confirmed the current attempt before showing text",
                                    seq = message.seq
                                );
                                Ok(())
                            })
                            .await;
                    }
                    return self.endpoint.apply_read_claim(grant).await;
                }
                // The final grant belongs to another attempt. It can only close a copy.
                self.endpoint
                    .run_changed(move |ctx| {
                        let grant =
                            grant.verify(&crate::succession::retention_key(ctx, message.space)?)?;
                        let mut views = grant.prior.views().to_vec();
                        views.push(grant.receipt.clone());
                        let claims = checked_views(ctx, message, &views)?;
                        if !claims.consumed() {
                            return Err(Outcome::PolicyDenied.into());
                        }
                        let key = seq_key(message.space, message.seq);
                        ctx.tx.put(kind::CLAIM, &key, &claims)?;
                        ctx.tx.delete(INTENT, &key)?;
                        ctx.tx.delete(GRANT, &key)?;
                        crate::dispatch::retire_local(
                            ctx,
                            message,
                            crate::dispatch::LocalBurn::Consumed,
                        )
                    })
                    .await?;
                return Err(Outcome::TargetBurned.into());
            }
            Err(error) => error,
        };
        // A bare refusal is not evidence of a consumed view. Global burns
        // are authenticated separately through the burn feed.
        if error.outcome() == Outcome::CasConflict {
            self.endpoint
                .run_changed(move |ctx| {
                    let key = seq_key(message.space, message.seq);
                    // A late answer must never cancel a newer local attempt.
                    if ctx.tx.get::<Signed<Receipt>>(INTENT, &key)?.as_ref() == Some(&asked) {
                        ctx.tx.delete(INTENT, &key)?;
                        ctx.tx.delete(GRANT, &key)?;
                    }
                    if confirming
                        && let Some(views) = ctx.tx.get::<ReadClaims>(kind::CLAIM, &key)?
                        && views.views().last() == Some(&asked)
                    {
                        crate::dispatch::view_unconfirmed(ctx, message)?;
                    }
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Delivery,
                        "the sequencer no longer grants this attempt",
                        outcome = Outcome::CasConflict
                    );
                    Ok(())
                })
                .await?;
            if confirming {
                return Err(Outcome::ViewConsumedUnconfirmed.into());
            }
        }
        Err(error)
    }
}

/// Rebuild the count from the signed header and each historical device key. The
/// grant's serialized owner, count and limit cannot authorize deletion by themselves.
pub(crate) fn checked_views(
    ctx: &Ctx<'_>,
    message: MessageRef,
    views: &[Signed<Receipt>],
) -> Result<ReadClaims> {
    let held = crate::receive::message(ctx.tx, message.space, message.seq)?
        .filter(|held| held.reference() == message)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let principal = ctx.principal()?;
    let mut claims = ReadClaims::new(message, principal, &held.header.statement.burn_class)?;
    for view in views {
        let rtk_proto::Issuer::Device(device) = view.statement.issuer() else {
            return Err(Outcome::PolicyDenied.into());
        };
        if crate::facts::signed_by(ctx.tx, device, view)? != Some(principal) {
            return Err(Outcome::PolicyDenied.into());
        }
        let key = crate::evidence::historical_signer(ctx, device, view)?;
        let authority = rtk_retention::integrity::DeviceAuthority { principal, key };
        claims.claim(device)?;
        claims.record_attempt(view, &[(device, authority)].into())?;
        claims.recover_unconfirmed();
    }
    Ok(claims)
}

pub(crate) const DELETION: &str = "view-deletion";

/// Recipient-local §8.6 evidence. The broker attests sequencing, the recipient
/// attests deletion. Neither signature authorizes a global burn.
#[derive(serde::Serialize)]
pub struct ViewTombstone {
    pub tombstone: rtk_proto::Tombstone,
    pub annotation: rtk_proto::SignedAnnotation,
    pub views: Vec<Signed<Receipt>>,
    pub deletion: Signed<Receipt>,
}

impl Endpoint {
    /// Resolve every signed view against this principal's historical devices.
    pub async fn view_tombstone(&self, message: MessageRef) -> Result<Option<ViewTombstone>> {
        self.run(move |ctx| {
            let held = crate::diagnostics::readable_message(ctx, message)?;
            let key = seq_key(message.space, message.seq);
            let Some(deletion) = ctx.tx.get::<Signed<Receipt>>(DELETION, &key)? else {
                return Ok(None);
            };
            let claims = ctx
                .tx
                .get::<ReadClaims>(kind::CLAIM, &key)?
                .ok_or_else(|| crate::store::corrupt("missing view claims"))?;
            let views = claims.views();
            let time = deletion.statement.observed_at();
            let annotation = held
                .annotation
                .verify(&crate::sequencer::key_of(ctx, &held.annotation)?)?;
            crate::evidence::historical_signer(
                ctx,
                held.header.statement.sender_device,
                &held.header,
            )?;
            crate::evidence::historical_signer(ctx, ctx.inner.device, &deletion)?;
            if annotation.message_ref() != message
                || held.header.digest()? != message.header_digest
                || !deletion.statement.claims_deletion()
                || deletion.statement.issuer() != rtk_proto::Issuer::Device(ctx.inner.device)
                || deletion.statement.subject() != &ReceiptSubject::Message(message)
                || !checked_views(ctx, message, views)?.consumed()
                || views.iter().any(|v| v.statement.observed_at() > time)
            {
                return Err(crate::store::corrupt("view tombstone"));
            }
            let view_claims = views
                .iter()
                .map(rtk_retention::integrity::receipt_digest)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(Some(ViewTombstone {
                tombstone: rtk_proto::Tombstone {
                    seq: message.seq,
                    signed_header: held.header,
                    burn_authorization: rtk_proto::BurnAuthorization::PerPrincipal { view_claims },
                    time,
                },
                annotation: held.annotation,
                views: views.to_vec(),
                deletion,
            }))
        })
        .await
    }
}
