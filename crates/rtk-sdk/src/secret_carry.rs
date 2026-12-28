//! S1 carry (PRD §7.11 "Three ways to carry a secret" and its S1 sequence): a carrier forwards a
//! `secret` message it holds, whose envelopes are sealed to the final user's custodian key,
//! unchanged into a space with that user. The carrier opens nothing and calls no custodian: it
//! holds no key that opens the envelope, and the final custodian verifies the creator's policy
//! signature and its own key when it accepts the message.
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_proto::{Payload, SealedBody, SecretPayload};
use rtk_types::{MessageRef, Outcome, SpaceId, ThreadId};

impl Endpoint {
    /// Forward the `secret` message `source` unchanged into `thread` of `space`: its handle, every
    /// envelope (each sealed to a recipient's custodian key, which this endpoint cannot open) and
    /// the creator-signed policy. Handing a secret onward needs `secret:share` where it is
    /// (§7.11), under the same fresh authority, restore and andon gates its uses pass
    /// (`policy-denied` otherwise). A message with a burn class is not forwarded: its copy would
    /// outlive the burn. The target space's secret constraints are its recipients' to enforce,
    /// at receipt and again at custody handoff, as for any `secret` message.
    pub async fn forward_sealed_secret(
        &self,
        source: MessageRef,
        space: SpaceId,
        thread: ThreadId,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::withdrawal::require_named(ctx.tx, "secret.s1")?;
            let payload = carried(ctx, source)?;
            crate::outbox::queue(ctx, Compose::new(space, thread, Payload::Secret(payload)))
        })
        .await
    }
}

/// The secret payload of a `secret` message this endpoint holds the content of (one it sent, or
/// one that passed its receive pipeline, its consent included), without a burn class, where the
/// caller may share it.
fn carried(ctx: &mut Ctx<'_>, source: MessageRef) -> Result<SecretPayload> {
    crate::secret_gate::gate_state(ctx, source.space, "secret:share")?.require()?;
    if let Err(outcome) = crate::dispatch::retention_gate(ctx, source)? {
        return Err(SdkError::Outcome(outcome));
    }
    // The retention gate passed: this endpoint holds the message as `source` names it.
    let held = crate::receive::message(ctx.tx, source.space, source.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    if !held.header.statement.burn_class.triggers.is_none() {
        return Err(Outcome::PolicyDenied.into());
    }
    let body = crate::receive::message_body(ctx.tx, source.space, source.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let Payload::Secret(payload) = SealedBody::from_plaintext(&body)?.payload else {
        return Err(Outcome::PolicyDenied.into());
    };
    Ok(payload)
}
