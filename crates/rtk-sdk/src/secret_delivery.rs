//! Transport repair (§4.5, §7.11). A reply can replace only a pending
//! envelope of an authenticated message. It is not a SecretPayload and
//! cannot register a gift, reset a budget or choose a different deadline.
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError, SecretGift};
use rtk_crypto::X25519Public;
use rtk_proto::{Audience, ControlPayload, Payload, SecretEnvelope, SecretPayload, Signed};
use rtk_types::{
    DeviceId, DurationMs, MessageRef, Outcome, PrincipalId, SecretHandleId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk.secret.delivery/1";
/// Where the answer to a request goes: a space, and somebody in it.
const VIA: &str = "secret-delivery-via";
const SENT: &str = "secret-delivery-sent";
// §4.7. No seal, key or policy survives here, only which device confirmed custody.
const DELIVERED: &str = "secret-delivered";
const REQUESTS: &str = "secret-delivery-requests";
const WAITING: &str = "secret-delivery-waiting";
const RETRY: DurationMs = DurationMs::from_mins(2);
const GONE: &str = "secret-delivery-gone";
const REFUSED: &str = "secret-relay-refused";
const NOTICE: &str = "secret-delivery-notice";

use rtk_proto::SecretDeliveryReply as Reply;
pub use rtk_proto::SecretDeliveryRequest;
#[derive(Serialize, Deserialize)]
enum Control {
    Ask(Signed<SecretDeliveryRequest>),
    Answer(Signed<Reply>),
    Refused(MessageRef),
}

#[derive(Serialize, Deserialize)]
struct Waiting {
    request: SecretDeliveryRequest,
    /// Who may bring the answer: the sender, or everybody there who carried this gift here.
    from: BTreeSet<DeviceId>,
    at: Timestamp,
    message: MessageRef,
    reply: Option<Signed<Reply>>,
}

type Sent = (MessageRef, SecretGift, DeviceId, X25519Public);

pub(crate) fn sent(ctx: &Ctx<'_>, message: MessageRef, payload: &SecretPayload) -> Result<()> {
    let Some(authority) = &payload.authority else {
        return Ok(());
    };
    let gift = SecretGift::new(&authority.statement, payload.handle.expiry())?;
    let gift = crate::secret_proof::source(ctx, gift)?;
    if crate::secret_standing::made_here(ctx, &gift)? && gift.space != message.space {
        // The maker carries its own gift. Its original message stays the record of it.
        return Ok(());
    }
    for e in &payload.envelopes {
        if e.device != ctx.inner.device {
            ctx.tx.put(
                SENT,
                &e.delivery_id()?,
                &(message, gift, e.device, e.custodian_key),
            )?;
        }
    }
    Ok(())
}

fn queue(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    to: BTreeSet<PrincipalId>,
    control: Control,
) -> Result<OutboxId> {
    // Asking for a secret, or saying why none comes, gives nobody any.
    let gives = matches!(&control, Control::Answer(answer) if answer.statement.envelope.is_some());
    for one in &to {
        crate::secret_consent::require_recipient(ctx, *one)?;
        if gives {
            crate::probation::require_no_stranger(ctx, *one)?;
        }
    }
    let record = crate::space::load(ctx.tx, space)?;
    let mut compose = Compose::new(
        space,
        record.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(&control)?,
        }),
    );
    if let Control::Answer(answer) = &control
        && answer.statement.envelope.is_some()
    {
        compose.burn = Some(crate::secret_standing::policy_burn(
            answer.statement.request.gift.expires,
        ));
    }
    compose.audience = Audience::Principals(to);
    crate::outbox::queue(ctx, compose)
}

/// What the protocol owes another device. That it cannot be queued refuses nothing here.
fn said(queued: Result<crate::OutboxId>) -> Result<()> {
    if let Err(outcome) = crate::receive::verdict(queued)? {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Delivery,
            "a word on the delivery of a secret could not be queued",
            outcome
        );
    }
    Ok(())
}

pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let Ok(control) = rtk_codec::from_slice::<Control>(bytes) else {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Delivery,
            "a word on the delivery of a secret cannot be read",
            space,
            device
        );
        return Ok(());
    };
    match control {
        Control::Refused(message) => {
            // The sealed control authenticates its sender. Bind the report
            // to the exact destination device and message, never the handle
            // alone. It is advisory and cannot authorize a refund.
            let mut relayed = false;
            for (_, (sent, gift, to, _)) in ctx.tx.scan::<Sent>(SENT, &[])? {
                relayed |= sent == message
                    && device == to
                    && gift.space == space
                    && !crate::secret_standing::made_here(ctx, &gift)?;
            }
            if message.space == space && relayed {
                ctx.tx.put(REFUSED, &rtk_codec::to_vec(&message)?, &())?;
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Delivery,
                    "recipient refused the relay; transferred uses remain spent",
                    space = message.space,
                    seq = message.seq,
                    device
                );
            }
        }
        Control::Ask(signed) => {
            let r = &signed.statement;
            let original = ctx
                .tx
                .get::<(MessageRef, SecretGift, DeviceId, X25519Public)>(SENT, &r.id)?;
            let Ok(key) =
                crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, r.recipient, r.device)
            else {
                return Ok(());
            };
            if signed.verify(&key).is_err() {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Delivery,
                    "a request about a secret is not signed by its device",
                    space,
                    device = r.device
                );
                return Ok(());
            }
            let Some((message, gift, to, old)) = original else {
                // A receipt may have crossed a delayed request. No authority
                // is granted by answering that this sealer has nothing left.
                if r.next.is_some()
                    && crate::secret_standing::made_here(ctx, &r.gift)?
                    && r.gift.space == space
                    && r.recipient == principal
                    && r.device == device
                {
                    let reply = Signed::sign(
                        Reply {
                            request: r.clone(),
                            envelope: None,
                        },
                        ctx.inner.keys().signing(),
                    )?;
                    said(queue(
                        ctx,
                        space,
                        [principal].into(),
                        Control::Answer(reply),
                    ))?;
                }
                return Ok(());
            };
            // The maker carried it here itself, and the recipient answers to it directly.
            let made = crate::secret_standing::made_here(ctx, &gift)?;
            let own = made
                && gift.space != space
                && crate::secret_proof::carried_into(ctx, message, space)?;
            if r.receipt.is_some() == r.next.is_some()
                || !own && message.space != space
                || to != r.device
                || gift != crate::secret_proof::source(ctx, r.gift)?
                || old != r.previous
            {
                return Ok(());
            }
            if gift.space != space && !own {
                // S1 return path. Only the actual final device may ask here.
                if device == r.device && principal == r.recipient {
                    said(queue(
                        ctx,
                        gift.space,
                        [gift.creator].into(),
                        Control::Ask(signed),
                    ))?;
                }
                return Ok(());
            }
            if device != r.device {
                if own || !made || crate::secret_proof::subject(ctx, message)?.is_none() {
                    return Ok(());
                }
                ctx.tx.put(VIA, &r.id, &(space, principal))?;
            } else {
                if principal != r.recipient {
                    return Ok(());
                }
                if own {
                    ctx.tx.put(VIA, &r.id, &(space, principal))?;
                } else {
                    ctx.tx.delete(VIA, &r.id)?;
                }
            }
            if ctx
                .tx
                .get::<SecretDeliveryRequest>(REQUESTS, &r.id)?
                .is_none_or(|old| old.next.is_some())
            {
                ctx.tx.put(REQUESTS, &r.id, r)?;
            }
        }
        Control::Answer(signed) => {
            let r = &signed.statement.request;
            if r.device != ctx.inner.device {
                // Only a carrier with a matching outgoing copy can send this
                // back. It never substitutes its own signature.
                let Some((message, gift, to, old)) =
                    ctx.tx
                        .get::<(MessageRef, SecretGift, DeviceId, X25519Public)>(SENT, &r.id)?
                else {
                    return Ok(());
                };
                if gift == crate::secret_proof::source(ctx, r.gift)?
                    && to == r.device
                    && old == r.previous
                    && gift.device == device
                    && gift.creator == principal
                    && gift.space == space
                    && message.space != space
                    && let Ok(key) = crate::facts::device_key(
                        ctx.tx,
                        ctx.now,
                        &ctx.inner.trust,
                        principal,
                        device,
                    )
                    && signed.verify(&key).is_ok()
                {
                    said(queue(
                        ctx,
                        message.space,
                        [r.recipient].into(),
                        Control::Answer(signed),
                    ))?;
                }
                return Ok(());
            }
            let Some(mut waiting) = ctx.tx.get::<Waiting>(WAITING, &r.id)? else {
                return Ok(());
            };
            let key = if space == r.gift.space {
                crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, device).ok()
            } else {
                crate::secret_proof::maker_key(ctx, &r.gift)?
            };
            let Some(key) = key else { return Ok(()) };
            let Ok(reply) = signed.verify(&key) else {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Delivery,
                    "an answer about a secret is not signed by its device",
                    space,
                    device
                );
                return Ok(());
            };
            if r.device != ctx.inner.device
                || !waiting.from.contains(&device)
                || space != waiting.message.space
                || waiting.request != *r
                || waiting.reply.is_some()
                || reply
                    .envelope
                    .as_ref()
                    .is_some_and(|e| e.device != r.device || Some(e.custodian_key) != r.next)
            {
                return Ok(());
            }
            if reply.envelope.is_none() {
                ctx.tx.put(GONE, &r.id, &())?;
                ctx.tx
                    .put(NOTICE, r.gift.handle.as_bytes(), &Outcome::NotFound)?;
            }
            waiting.reply = Some(signed.clone());
            ctx.tx.put(WAITING, &r.id, &waiting)?;
        }
    }
    Ok(())
}

/// Do not wake the daemon again on its own send while the remote device
/// is away. A reply, expiry or the retry interval makes it runnable.
pub(crate) fn outstanding(ctx: &Ctx<'_>) -> Result<Vec<(MessageRef, SecretGift)>> {
    Ok(ctx
        .tx
        .scan::<Waiting>(WAITING, &[])?
        .into_iter()
        .filter_map(|(_, w)| {
            (w.reply.is_none()
                && ctx.now < w.request.gift.expires
                && ctx.now.saturating_since(w.at) < RETRY)
                .then_some((w.message, w.request.gift))
        })
        .collect())
}

/// Remove temporary ciphertext at the end of handover, including a refusal.
pub(crate) fn finish(ctx: &Ctx<'_>, message: MessageRef) -> Result<()> {
    for (id, waiting) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if message == waiting.message || waiting.request.gift.expires <= ctx.now {
            ctx.tx.delete(WAITING, &id)?;
        }
    }
    Ok(())
}

/// Applied after the original message passed dispatch and retention again.
pub(crate) fn replace(
    ctx: &Ctx<'_>,
    envelope: &mut SecretEnvelope,
) -> Result<Option<Box<rtk_proto::SecretRepair>>> {
    let id = envelope.delivery_id()?;
    if ctx.tx.exists(GONE, &id)? {
        return Err(Outcome::NotFound.into());
    }
    if let Some(waiting) = ctx.tx.get::<Waiting>(WAITING, &id)?
        && let Some(reply) = waiting.reply
    {
        *envelope = reply
            .statement
            .envelope
            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
        return Ok(Some(Box::new(rtk_proto::SecretRepair {
            request: reply.statement.request,
            signature: reply.signature,
        })));
    }
    Ok(None)
}

impl Endpoint {
    /// Repeat the same question only after a timeout or another key change.
    pub async fn request_secret_delivery(
        &self,
        message: MessageRef,
        next: X25519Public,
    ) -> Result<()> {
        self.ask_delivery(message, Some(next)).await
    }
    pub async fn acknowledge_secret_delivery(&self, message: MessageRef) -> Result<()> {
        self.ask_delivery(message, None).await
    }
    async fn ask_delivery(&self, message: MessageRef, next: Option<X25519Public>) -> Result<()> {
        let queued = self
            .run(move |ctx| {
                let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                let Payload::Secret(payload) = crate::receive::held_body(ctx.tx, &held)?.payload
                else {
                    return Err(Outcome::NotVisible.into());
                };
                let original = payload
                    .envelopes
                    .iter()
                    .find(|e| e.device == ctx.inner.device)
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                let gift = crate::secret_standing::delivery_in(ctx, message)?
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?
                    .gift;
                // One carrier can be gone or away. The maker answers through any other as well.
                let (from, to) = if crate::secret_proof::is_carried(&gift)? {
                    crate::secret_proof::forwarders(ctx, &payload, message.space)?
                        .into_iter()
                        .unzip()
                } else {
                    let sender = held.header.statement.sender_device;
                    (BTreeSet::from([sender]), BTreeSet::from([held.sender]))
                };
                if from.is_empty() {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let id = original.delivery_id()?;
                let request = SecretDeliveryRequest {
                    id,
                    gift,
                    device: ctx.inner.device,
                    recipient: ctx.principal()?,
                    receipt: if next.is_none() {
                        Some(Signed::sign(
                            rtk_proto::SecretReceipt {
                                delivery: id,
                                principal: ctx.principal()?,
                                device: ctx.inner.device,
                            },
                            ctx.inner.keys().signing(),
                        )?)
                    } else {
                        None
                    },
                    previous: original.custodian_key,
                    next,
                };
                if next.is_some() {
                    if let Some(old) = ctx.tx.get::<Waiting>(WAITING, &id)?
                        && old.request == request
                        && (old.reply.is_some() || ctx.now.saturating_since(old.at) < RETRY)
                    {
                        return Ok(false);
                    }
                    ctx.tx.put(
                        WAITING,
                        &id,
                        &Waiting {
                            request: request.clone(),
                            at: ctx.now,
                            message,
                            from,
                            reply: None,
                        },
                    )?;
                    ctx.tx
                        .put(NOTICE, gift.handle.as_bytes(), &Outcome::PolicyInputStale)?;
                } else {
                    ctx.tx.delete(WAITING, &id)?;
                    ctx.tx.delete(NOTICE, gift.handle.as_bytes())?;
                    ctx.tx.delete(
                        crate::secret_consent::RECEIVED,
                        &crate::store::seq_key(message.space, message.seq),
                    )?;
                    #[cfg(feature = "test-support")]
                    rtk_env::failpoint!("secret.receipt.before_queue")
                        .map_err(|_| SdkError::Outcome(Outcome::Failed))?;
                }
                let signed = Signed::sign(request, ctx.inner.keys().signing())?;
                queue(ctx, message.space, to, Control::Ask(signed))?;
                Ok(true)
            })
            .await?;
        if queued {
            self.notify();
        }
        Ok(())
    }

    pub async fn secret_delivery_notice(&self, handle: SecretHandleId) -> Result<Option<Outcome>> {
        self.run(move |ctx| ctx.tx.get(NOTICE, handle.as_bytes()))
            .await
    }

    /// A refusal is evidence of a failed handover, never proof of erasure.
    pub async fn relay_refused(&self, message: MessageRef) -> Result<bool> {
        self.inspect(move |ctx| ctx.tx.exists(REFUSED, &rtk_codec::to_vec(&message)?))
            .await
    }

    /// Preserve the typed outcome for the person inspecting this delivery.
    pub async fn record_secret_refusal(&self, message: MessageRef, outcome: Outcome) -> Result<()> {
        self.run_changed(move |ctx| {
            if let Some(row) = crate::secret_standing::delivery_in(ctx, message)?
                && row.recipients.contains(&ctx.inner.device)
            {
                ctx.tx.put(NOTICE, row.gift.handle.as_bytes(), &outcome)?;
                if row.onward
                    && message.space == row.gift.space
                    && let Some(held) = crate::receive::message(ctx.tx, message.space, message.seq)?
                    && (held.sender, held.header.statement.sender_device)
                        != (row.gift.creator, row.gift.device)
                {
                    queue(
                        ctx,
                        message.space,
                        [held.sender].into(),
                        Control::Refused(message),
                    )?;
                }
            }
            Ok(())
        })
        .await
    }

    /// Resolve a previously sealed destination. Only a checked S1 return
    /// path may refer to a recipient outside the originating roster.
    pub async fn delivery_recipient(
        &self,
        request: &SecretDeliveryRequest,
        source: Option<&crate::KtSource>,
    ) -> Result<crate::SecretRecipient> {
        let id = request.id;
        let via = self.run(move |ctx| ctx.tx.exists(VIA, &id)).await?;
        let recipient = self
            .resolve_recipient(
                (!via).then_some(request.gift.space),
                request.recipient,
                Some(request.device),
                source,
            )
            .await?;
        #[cfg(feature = "test-support")]
        let recipient = {
            // One stale observation per repair round. Keep the actual
            // identity and keys so all other delivery checks still run.
            let mut recipient = recipient;
            for fault in ["repair.posture", "repair.class", "repair.no_custodian"] {
                if rtk_env::failpoint!(fault).is_err() {
                    rtk_env::failpoints::remove(fault);
                    match fault {
                        "repair.posture" => recipient.enforcement = rtk_types::EnforcementClass::X0,
                        "repair.class" => recipient.class = rtk_types::CustodianClass::Sc3,
                        _ => return Err(Outcome::UnsupportedForRecipient.into()),
                    }
                    break;
                }
            }
            recipient
        };
        Ok(recipient)
    }
    /// Read the original signed policy to repeat the custody floor check.
    pub async fn outgoing_secret(&self, request: &SecretDeliveryRequest) -> Result<SecretPayload> {
        let id = request.id;
        self.run(move |ctx| {
            let (message, _, _, _) = ctx
                .tx
                .get::<(MessageRef, SecretGift, DeviceId, X25519Public)>(SENT, &id)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if let Payload::Secret(payload) = crate::receive::held_body(ctx.tx, &held)?.payload {
                Ok(payload)
            } else {
                Err(Outcome::NotFound.into())
            }
        })
        .await
    }
    pub async fn secret_delivery_requests(&self) -> Result<Vec<SecretDeliveryRequest>> {
        self.run(|ctx| {
            for (id, (message, gift, _, _)) in ctx.tx.scan::<Sent>(SENT, &[])? {
                // Keep the route until a pending request has been answered.
                if gift.expires <= ctx.now
                    || (!ctx.tx.exists(REQUESTS, &id)?
                        && matches!(
                            crate::secret_standing::standing(ctx, &gift)?,
                            crate::SecretStanding::Ended(_)
                        ))
                {
                    ctx.tx.delete(REFUSED, &rtk_codec::to_vec(&message)?)?;
                    ctx.tx.delete(VIA, &id)?;
                    ctx.tx.delete(SENT, &id)?;
                    ctx.tx.delete(REQUESTS, &id)?;
                }
            }
            Ok(ctx
                .tx
                .scan::<SecretDeliveryRequest>(REQUESTS, &[])?
                .into_iter()
                .map(|(_, r)| r)
                .collect())
        })
        .await
    }
    /// Handles whose recipient confirmed custody, even after delivery repair
    /// finished. Never count a request for a new seal as a receipt.
    pub async fn confirmed_deliveries(
        &self,
        principal: PrincipalId,
        device: Option<DeviceId>,
    ) -> Result<BTreeSet<SecretHandleId>> {
        self.run(move |ctx| {
            let mut prefix = principal.as_bytes().to_vec();
            if let Some(device) = device {
                prefix.extend_from_slice(device.as_bytes());
            }
            Ok(ctx
                .tx
                .scan::<SecretHandleId>(DELIVERED, &prefix)?
                .into_iter()
                .map(|(_, handle)| handle)
                .collect())
        })
        .await
    }

    /// After the custodian accepted the receipt, retire this delivery.
    pub async fn forget_secret_delivery(&self, id: [u8; 32]) -> Result<()> {
        self.run(move |ctx| {
            if let Some(request) = ctx.tx.get::<SecretDeliveryRequest>(REQUESTS, &id)?
                && request.receipt.is_some()
            {
                let handle = request.gift.handle;
                let key = [
                    request.recipient.as_bytes().as_slice(),
                    request.device.as_bytes(),
                    handle.as_bytes(),
                ]
                .concat();
                ctx.tx.put(DELIVERED, &key, &handle)?;
            }
            ctx.tx.delete(VIA, &id)?;
            ctx.tx.delete(SENT, &id)?;
            ctx.tx.delete(REQUESTS, &id)
        })
        .await
    }
    pub async fn answer_secret_delivery(
        &self,
        request: SecretDeliveryRequest,
        envelope: Option<SecretEnvelope>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let id = request.id;
            if ctx.tx.get::<SecretDeliveryRequest>(REQUESTS, &id)?.as_ref() != Some(&request)
                || request.next.is_none()
                || envelope.as_ref().is_some_and(|e| {
                    e.device != request.device || Some(e.custodian_key) != request.next
                })
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if envelope.is_some() {
                crate::secret_standing::require(ctx, &request.gift)?;
            }
            let (space, to) = match ctx.tx.get::<(SpaceId, PrincipalId)>(VIA, &id)? {
                Some(via) => via,
                None => (request.gift.space, request.recipient),
            };
            let reply = Signed::sign(Reply { request, envelope }, ctx.inner.keys().signing())?;
            let sent = queue(ctx, space, [to].into(), Control::Answer(reply))?;
            ctx.tx.delete(REQUESTS, &id)?;
            Ok(sent)
        })
        .await
    }
}
