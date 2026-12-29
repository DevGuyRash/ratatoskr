//! Broker-serialized, principal-wide read grants (§8.4). The broker records the attempted ordinal
//! before returning its signed grant. A device that lost the answer asks with the same receipt and
//! gets the same grant, until another device's view was recorded after it.
use crate::endpoint::{Ctx, Endpoint};
use crate::store::{kind, seq_key};
use crate::{InboxState, Result, SdkError};
pub use rtk_broker::read_claim::{ReadClaimGrant, ReadClaimRequest};
use rtk_proto::{Receipt, ReceiptKind, ReceiptSubject, Signed};
use rtk_retention::copy::ReadClaims;
use rtk_types::{HasOutcome, MessageRef, Outcome};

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
/// Whether the broker counts the views of `message`: another device of this principal received it
/// too, or it has files, which the broker serves to the device that holds the open view (§7.9).
fn counted_by_broker(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let Some(held) = crate::receive::message(ctx.tx, message.space, message.seq)? else {
        return Ok(false);
    };
    if held.reference() != message
        || !held.has_content()
        || !held.header.statement.burn_class.is_per_principal()
    {
        return Ok(false);
    }
    Ok(ctx
        .tx
        .exists(kind::CO_DEVICES, &seq_key(message.space, message.seq))?
        || !crate::receive::held_body(ctx.tx, &held)?
            .attachments
            .is_empty())
}

impl Endpoint {
    /// Prepare the exact receipt a broker claim service must serialize for this principal.
    pub async fn request_read_claim(&self, message: MessageRef) -> Result<ReadClaimRequest> {
        self.run(move |ctx| {
            crate::recovery_evidence::require_ready(ctx)?;
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            if held.reference() != message || !held.header.statement.burn_class.is_per_principal() {
                return Err(Outcome::PolicyDenied.into());
            }
            let record = crate::space::load(ctx.tx, message.space)?;
            crate::dispatch::revalidated(ctx, &record, message)?.map_err(SdkError::Outcome)?;
            // A view is not counted for a refusal this device already knows. A grant in hand means
            // it was counted.
            if counted_by_broker(ctx, message)?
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
                    let receipt = crate::receive::device_receipt(
                        ctx,
                        ReceiptKind::DispatchAttempted,
                        message,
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
            crate::recovery_evidence::require_ready(ctx)?;
            let space = signed.statement.prior.target().space;
            let grant = signed.verify(&crate::sequencer::key(ctx, space)?)?.clone();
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
    /// Whether a view of this message still needs the principal-wide claim: the broker counts its
    /// views, and this device holds neither an unused grant nor the open view.
    pub async fn view_shared(&self, message: MessageRef) -> Result<bool> {
        self.run(move |ctx| {
            let key = seq_key(message.space, message.seq);
            Ok(counted_by_broker(ctx, message)?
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
    /// Obtain the broker's claim for one view of `message` where the broker counts the views
    /// (§8.4). Nothing is shown yet: the view itself still records its attempt. A
    /// refusal says every view was taken, so this device's copy burns with them (§8.5).
    pub async fn claim_view(&self, message: MessageRef) -> Result<()> {
        if !self.endpoint.view_shared(message).await? {
            return Ok(());
        }
        match self.claim_once(message).await {
            // The receipt this device kept was overtaken by a view on another one.
            Err(error) if error.outcome() == Outcome::CasConflict => self.claim_once(message).await,
            answer => answer,
        }
    }

    async fn claim_once(&self, message: MessageRef) -> Result<()> {
        let request = self.endpoint.request_read_claim(message).await?;
        let answer = self
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                rtk_broker::read_claim::READ_CLAIM.into(),
                request,
            )
            .await;
        let error = match answer {
            Ok(frame) => {
                return self
                    .endpoint
                    .apply_read_claim(rtk_codec::from_slice(&frame.body)?)
                    .await;
            }
            Err(error) => error,
        };
        let burned = error.outcome() == Outcome::TargetBurned;
        if burned || error.outcome() == Outcome::CasConflict {
            self.endpoint
                .run_changed(move |ctx| {
                    ctx.tx
                        .delete(INTENT, &seq_key(message.space, message.seq))?;
                    if burned {
                        crate::dispatch::retire_local(
                            ctx,
                            message,
                            crate::dispatch::LocalBurn::Consumed,
                        )?;
                    }
                    Ok(())
                })
                .await?;
        }
        Err(error)
    }
}
