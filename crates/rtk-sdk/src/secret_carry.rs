//! S1 carry (PRD §7.11 "Three ways to carry a secret" and its S1 sequence): a carrier forwards a
//! `secret` message it holds, whose envelopes are sealed to the final user's custodian key,
//! into a space with that user. Only the authority changes to the maker’s signed disclosure for delivery. The carrier opens nothing and calls no custodian: it
//! holds no key that opens the envelope, and the final custodian verifies the creator's policy
//! signature and its own key when it accepts the message.
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_proto::{Payload, SealedBody, SecretPayload};
use rtk_types::{MessageRef, Outcome, SpaceId, ThreadId};

impl Endpoint {
    /// The daemon rechecks the final recipient's current custodian and
    /// class before it queues any disclosure. The send repeats the gates.
    #[cfg(feature = "secret-driver")]
    pub async fn forward_policy(
        &self,
        source: MessageRef,
    ) -> Result<rtk_secrets::policy::UsePolicy> {
        self.run(move |ctx| {
            let (_, payload, _) = carried(ctx, source)?;
            let bundle = rtk_custodian::PolicyBundle::decode(&payload.policy)
                .map_err(|_| Outcome::UnsupportedForRecipient)?;
            let [recipient] = bundle.policy.recipients.as_slice() else {
                return Err(Outcome::UnsupportedForRecipient.into());
            };
            let [envelope] = payload.envelopes.as_slice() else {
                return Err(Outcome::UnsupportedForRecipient.into());
            };
            if recipient.device != Some(envelope.device)
                || bundle.policy.carry_key.is_none()
                || !bundle.relays.is_empty()
            {
                return Err(Outcome::UnsupportedForRecipient.into());
            }
            Ok(bundle.policy)
        })
        .await
    }

    /// Forward from `source` into `thread` of `space`, keeping the handle, every
    /// envelope (each sealed to a recipient's custodian key, which this endpoint cannot open) and
    /// the creator-signed policy unchanged. Handing a secret onward needs `secret:share` where it is
    /// (§7.11), under the same fresh authority, restore and andon gates its uses pass
    /// (`policy-denied` otherwise). The policy deadline follows the ciphertext.
    /// Any additional burn restriction precludes forwarding. The target space's secret constraints are its recipients' to enforce,
    /// at receipt and again at custody handoff, as for any `secret` message.
    ///
    /// Also returns whether a recent word of the maker went along. Without one the recipient waits
    /// for it: the maker's device was asked in the same step.
    pub async fn forward_sealed_secret(
        &self,
        source: MessageRef,
        space: SpaceId,
        thread: ThreadId,
    ) -> Result<(OutboxId, bool)> {
        self.change_disclosing(move |ctx| {
            crate::withdrawal::require_named(ctx.tx, "secret.s1")?;
            let (gift, payload, burn) = carried(ctx, source)?;
            let target = crate::space::roster(ctx, space)?;
            if payload.envelopes.is_empty()
                || payload
                    .envelopes
                    .iter()
                    .any(|e| !target.iter().any(|d| d.device == e.device))
            {
                return Err(Outcome::NotAdmitted.into());
            }
            let mut recipients = std::collections::BTreeSet::new();
            for member in target
                .iter()
                .filter(|m| payload.envelopes.iter().any(|e| e.device == m.device))
            {
                crate::secret_consent::require_recipient(ctx, member.principal)?;
                crate::probation::require_no_stranger(ctx, member.principal)?;
                recipients.insert(member.principal);
            }
            if source.space != space {
                crate::secret_proof::may_carry(ctx, gift, &payload)?;
            }
            let mut compose = Compose::new(space, thread, Payload::Secret(payload.clone()));
            compose.burn = Some(burn);
            let sent = crate::outbox::queue(ctx, compose)?;
            let mut vouched = true;
            if source.space != space {
                crate::derivation::disclose_object_locally(
                    ctx,
                    crate::derivation::LocalDisclosure {
                        space: source.space,
                        path: rtk_proto::DisclosurePath::SecretCarry,
                        recipient_class: rtk_proto::RecipientClass::Custodian,
                        host_operated: false,
                        expiry: Some(payload.handle.expiry()),
                        operation: "secret.forward",
                    },
                    rtk_proto::DisclosedObject::Message(source),
                    &source,
                    &(space, &recipients),
                )?;
                vouched = crate::secret_proof::carry(ctx, gift, &payload, space, recipients)?;
            }
            Ok((sent, vouched))
        })
        .await
    }
}

/// The secret payload of a `secret` message this endpoint holds the content of (one it sent, or
/// one that passed its receive pipeline, its consent included), with its deadline, where the
/// caller may share it.
fn carried(
    ctx: &mut Ctx<'_>,
    source: MessageRef,
) -> Result<(crate::SecretGift, SecretPayload, rtk_proto::HeaderBurnClass)> {
    crate::secret_gate::gate_state(ctx, source.space, "secret:share")?.require()?;
    if let Err(outcome) = crate::dispatch::retention_gate(ctx, source)? {
        return Err(SdkError::Outcome(outcome));
    }
    // The retention gate passed: this endpoint holds the message as `source` names it.
    let held = crate::receive::message(ctx.tx, source.space, source.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;

    let body = crate::receive::message_body(ctx.tx, source.space, source.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let Payload::Secret(payload) = SealedBody::from_plaintext(&body)?.payload else {
        return Err(Outcome::PolicyDenied.into());
    };
    let authority = payload
        .authority
        .as_ref()
        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
    let a = &authority.statement;
    let destinations = a
        .onward
        .as_ref()
        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
    let root = crate::secret_standing::gift_in(ctx, source)?
        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
    if !root.onward
        || root.gift.handle != payload.handle.id()
        || payload
            .envelopes
            .iter()
            .any(|e| !destinations.contains(&e.device))
        || (!held.header.statement.burn_class.triggers.is_none()
            && held.header.statement.burn_class
                != crate::secret_standing::policy_burn(root.gift.expires))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::secret_consent::require_recipient(ctx, ctx.principal()?)?;
    authority.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        a.creator,
        a.device,
    )?)?;
    let projected = crate::secret_proof::project(payload)?;
    if crate::secret_proof::ended(ctx, &projected)? {
        return Err(Outcome::SecretUseDenied { reason: None }.into());
    }
    crate::secret_standing::require(ctx, &root.gift)?;
    Ok((root.gift, projected, held.header.statement.burn_class))
}
