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

pub(crate) const CONTROL: &str = "rtk.secret.delivery/1";
const SENT: &str = "secret-delivery-sent";
const REQUESTS: &str = "secret-delivery-requests";
const WAITING: &str = "secret-delivery-waiting";
const NOTICE: &str = "secret-delivery-notice";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDeliveryRequest {
    pub id: [u8; 32],
    pub recipient: PrincipalId,
    pub device: DeviceId,
    pub previous: X25519Public,
    /// None acknowledges durable acceptance.
    pub next: Option<X25519Public>,
    pub receipt: Option<Signed<rtk_proto::SecretReceipt>>,
    pub gift: SecretGift,
}
impl rtk_proto::Statement for SecretDeliveryRequest {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.secret.delivery-request",
            rtk_crypto::KeyClass::Device,
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Reply {
    request: SecretDeliveryRequest,
    envelope: Option<SecretEnvelope>,
}
impl rtk_proto::Statement for Reply {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.secret.delivery-reply",
            rtk_crypto::KeyClass::Device,
        )
    }
}
#[derive(Serialize, Deserialize)]
enum Control {
    Ask(Signed<SecretDeliveryRequest>),
    Answer(Signed<Reply>),
}

#[derive(Serialize, Deserialize)]
struct Waiting {
    request: SecretDeliveryRequest,
    sender: DeviceId,
    at: Timestamp,
    reply: Option<Reply>,
}

pub(crate) fn sent(ctx: &Ctx<'_>, message: MessageRef, payload: &SecretPayload) -> Result<()> {
    let Some(authority) = &payload.authority else {
        return Ok(());
    };
    let gift = SecretGift::new(&authority.statement, payload.handle.expiry())?;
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

fn queue(ctx: &mut Ctx<'_>, space: SpaceId, to: PrincipalId, control: Control) -> Result<OutboxId> {
    crate::secret_consent::require_recipient(ctx, to)?;
    let record = crate::space::load(ctx.tx, space)?;
    let mut compose = Compose::new(
        space,
        record.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(&control)?,
        }),
    );
    compose.audience = Audience::Principals([to].into());
    crate::outbox::queue(ctx, compose)
}

pub(crate) fn receive(
    ctx: &Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let Ok(control) = rtk_codec::from_slice::<Control>(bytes) else {
        return Ok(());
    };
    let Ok(key) = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, device)
    else {
        return Ok(());
    };
    match control {
        Control::Ask(signed) => {
            let Ok(r) = signed.verify(&key) else {
                return Ok(());
            };
            let Some((message, gift, to, old)) =
                ctx.tx
                    .get::<(MessageRef, SecretGift, DeviceId, X25519Public)>(SENT, &r.id)?
            else {
                return Ok(());
            };
            if r.receipt.is_some() == r.next.is_some()
                || message.space != space
                || r.recipient != principal
                || r.device != device
                || to != device
                || gift != r.gift
                || old != r.previous
            {
                return Ok(());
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
            let Ok(reply) = signed.verify(&key) else {
                return Ok(());
            };
            let r = &reply.request;
            let Some(mut waiting) = ctx.tx.get::<Waiting>(WAITING, &r.id)? else {
                return Ok(());
            };
            if r.device != ctx.inner.device
                || waiting.sender != device
                || space != r.gift.space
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
                ctx.tx
                    .put(NOTICE, r.gift.handle.as_bytes(), &(r.id, true))?;
            }
            waiting.reply = Some(reply.clone());
            ctx.tx.put(WAITING, &r.id, &waiting)?;
        }
    }
    Ok(())
}

/// Applied after the original message passed dispatch and retention again.
pub(crate) fn replace(ctx: &Ctx<'_>, envelope: &mut SecretEnvelope) -> Result<()> {
    if let Some(waiting) = ctx.tx.get::<Waiting>(WAITING, &envelope.delivery_id()?)?
        && let Some(reply) = waiting.reply
    {
        *envelope = reply.envelope.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    }
    Ok(())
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
                let sender = held.header.statement.sender_device;
                let to = held.sender;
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
                        && (old.reply.is_some()
                            || ctx.now.saturating_since(old.at) < DurationMs::from_mins(2))
                    {
                        return Ok(false);
                    }
                    ctx.tx.put(
                        WAITING,
                        &id,
                        &Waiting {
                            request: request.clone(),
                            at: ctx.now,
                            sender,
                            reply: None,
                        },
                    )?;
                    ctx.tx.put(NOTICE, gift.handle.as_bytes(), &(id, false))?;
                } else {
                    ctx.tx.delete(WAITING, &id)?;
                    ctx.tx.delete(NOTICE, gift.handle.as_bytes())?;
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
        self.run(move |ctx| {
            Ok(ctx
                .tx
                .get::<([u8; 32], bool)>(NOTICE, handle.as_bytes())?
                .map(|(_, gone)| {
                    if gone {
                        Outcome::NotFound
                    } else {
                        Outcome::PolicyInputStale
                    }
                }))
        })
        .await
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
            Ok(ctx
                .tx
                .scan::<SecretDeliveryRequest>(REQUESTS, &[])?
                .into_iter()
                .map(|(_, r)| r)
                .collect())
        })
        .await
    }
    pub async fn forget_secret_delivery(&self, id: [u8; 32]) -> Result<()> {
        self.run(move |ctx| {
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
            let space = request.gift.space;
            let to = request.recipient;
            let reply = Signed::sign(Reply { request, envelope }, ctx.inner.keys().signing())?;
            let sent = queue(ctx, space, to, Control::Answer(reply))?;
            ctx.tx.delete(REQUESTS, &id)?;
            Ok(sent)
        })
        .await
    }
}
