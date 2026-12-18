//! Broker-serialized, principal-wide read grants (§8.4). The broker records the attempted
//! ordinal before returning its signed grant; losing that response consumes the ordinal.
use crate::endpoint::{Ctx, Endpoint};
use crate::store::{Tx, kind, seq_key};
use crate::{InboxState, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Receipt, ReceiptKind, ReceiptSubject, Signed, Statement};
use rtk_retention::copy::ReadClaims;
use rtk_types::{MessageRef, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};

const INTENT: &str = "read-intent";
const GRANT: &str = "read-grant";

/// A signed attempted-dispatch receipt to be committed by the shared claim service. It is
/// never injected or reported as complete before the service returns a grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadClaimRequest {
    /// Principal whose devices share the counter.
    pub principal: PrincipalId,
    /// Recipient device's signed receipt, bound to the exact message.
    pub receipt: Signed<Receipt>,
}
/// The broker's permission for one exact recorded attempt. `prior` is the claimed state
/// immediately before applying `receipt`; the broker durably applies the receipt first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadClaimGrant {
    /// Claimed counter before this receipt.
    pub prior: ReadClaims,
    /// The exact receipt the broker recorded.
    pub receipt: Signed<Receipt>,
}
impl Statement for ReadClaimGrant {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.read-grant", KeyClass::Broker)
    }
}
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
pub(crate) fn recover(tx: &Tx<'_>) -> Result<()> {
    let mut after = None;
    loop {
        let page = tx.scan_after::<ReadClaimGrant>(GRANT, &[], after.as_deref(), 128)?;
        if page.is_empty() {
            break;
        }
        for (key, grant) in page {
            let message = grant.prior.target();
            if let Some(mut entry) = crate::dispatch::inbox_entry(tx, message)? {
                entry.state = InboxState::ViewConsumedUnconfirmed;
                crate::dispatch::store_entry(tx, &entry)?;
                crate::receive::queue_denial(tx, message, Outcome::ViewConsumedUnconfirmed)?;
            }
            after = Some(key);
        }
    }
    tx.delete_prefix(GRANT, &[])?;
    tx.delete_prefix(INTENT, &[])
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
            let receipt =
                crate::receive::device_receipt(ctx, ReceiptKind::DispatchAttempted, message)?;
            ctx.tx
                .put(INTENT, &seq_key(message.space, message.seq), &receipt)?;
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
            let grant = signed.verify(&ctx.inner.trust.broker)?.clone();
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
