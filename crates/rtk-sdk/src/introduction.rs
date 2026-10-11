//! Known-principal introductions and the isolated contact airlock (§12.9).
use crate::endpoint::Ctx;
use crate::store::{kind, seq_key};
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_proto::{Audience, IntroductionPayload, Payload};
use rtk_types::{MessageRef, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

const HELD: &str = "introduction-airlock";

/// Untrusted introduction metadata for the recipient's controller. It never enters an inbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Introduction {
    pub message: MessageRef,
    pub sender: PrincipalId,
    pub subject: PrincipalId,
    pub note: String,
    pub proposed_space: SpaceId,
    pub until: Timestamp,
}

impl Endpoint {
    pub async fn send_introduction(
        &self,
        space: SpaceId,
        recipient: PrincipalId,
        subject: PrincipalId,
        text: String,
    ) -> Result<OutboxId> {
        if text.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            if !record.policy.holds(me, "send") {
                return Err(Outcome::PolicyDenied.into());
            }
            let members = crate::space::info(ctx, space)?.members;
            if !members.contains(&recipient) {
                return Err(Outcome::NotVisible.into());
            }
            if crate::facts::load(ctx.tx, subject)?.is_none() {
                return Err(Outcome::NotFound.into());
            }
            let world = crate::consent::world(ctx, &record, me, Some(record.main_thread))?;
            if matches!(
                crate::consent::published(
                    ctx,
                    space,
                    recipient,
                    rtk_proto::ConsentAction::Contact,
                    &world
                )?,
                rtk_policy::ConsentResult::Deny { .. }
            ) {
                return Err(Outcome::DeclinedByRecipientPolicy.into());
            }
            let payload = IntroductionPayload {
                subject,
                note: text,
                proposed_space: space,
            };
            let mut compose = Compose::new(
                space,
                record.main_thread,
                Payload::Introduction(rtk_codec::to_vec(&payload)?),
            );
            compose.audience = Audience::Principals([recipient].into());
            compose.wake = rtk_types::WakeLevel::None;
            crate::outbox::queue(ctx, compose)
        })
        .await
    }

    /// Controller-visible introductions; lapsed entries and their controlled copies burn first.
    pub async fn introductions(&self) -> Result<Vec<Introduction>> {
        self.run_changed(|ctx| {
            let mut items = Vec::new();
            for (key, mut item) in ctx.tx.scan::<Introduction>(HELD, &[])? {
                if item.until <= ctx.now {
                    if let Some(mut message) =
                        crate::receive::message(ctx.tx, item.message.space, item.message.seq)?
                    {
                        crate::burn::derived(ctx.tx, &message, None)?;
                        message.status = crate::receive::MessageStatus::Burned;
                        ctx.tx.put(kind::MESSAGE, &key, &message)?;
                        ctx.tx.clear_secret(kind::MESSAGE, &key)?;
                    }
                    ctx.tx.delete(HELD, &key)?;
                } else {
                    let record = crate::space::load(ctx.tx, item.message.space)?;
                    if record.policy.holds(ctx.principal()?, "read") {
                        // Read the note only from the protected message body; the index has no prose.
                        let bytes = crate::receive::message_body(
                            ctx.tx,
                            item.message.space,
                            item.message.seq,
                        )?
                        .ok_or(SdkError::Outcome(Outcome::TargetBurned))?;
                        let body = rtk_proto::SealedBody::from_plaintext(&bytes)?;
                        if let Payload::Introduction(bytes) = body.payload {
                            item.note = rtk_codec::from_slice::<IntroductionPayload>(&bytes)?.note;
                            items.push(item);
                        }
                    }
                }
            }
            Ok(items)
        })
        .await
    }
}

pub(crate) fn hold(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    message: MessageRef,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let payload: IntroductionPayload = rtk_codec::from_slice(bytes)?;
    if payload.note.len() > 4096 || payload.proposed_space != record.space {
        return Err(Outcome::Malformed.into());
    }
    if matches!(
        crate::consent::decide(
            ctx,
            rtk_proto::ConsentAction::Contact,
            record,
            sender,
            Some(record.main_thread)
        )?,
        rtk_policy::ConsentResult::Deny { .. }
    ) {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    ctx.tx.put(
        HELD,
        &seq_key(message.space, message.seq),
        &Introduction {
            message,
            sender,
            subject: payload.subject,
            note: String::new(),
            proposed_space: payload.proposed_space,
            until: ctx.now.saturating_add(rtk_types::defaults::AIRLOCK_WINDOW),
        },
    )
}
