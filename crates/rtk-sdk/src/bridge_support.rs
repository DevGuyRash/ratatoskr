//! Read facts for notify senders and bridge endpoints (PRD §17.6, §12.9, §8.4, §7.11).
//!
//! These accessors answer only what the outbound gates need: who authored a held message,
//! whether it is view-limited or burned, the author's sealed `derivative_policy`, and the
//! author's published consent projection. Sealed content is returned only to a caller that
//! already holds the message (`bridge_message`); a secret payload is reduced to its handle
//! here, so no envelope or policy can reach a platform adapter.
use crate::{Endpoint, Result, SdkError};
use rtk_policy::ProjectionStore;
use rtk_proto::{DerivativePolicy, Payload, SealedBody};
use rtk_types::{Kind, MessageRef, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp};
use std::collections::BTreeSet;

/// Non-content facts of one held message. Available for view-limited messages without
/// consuming their view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageFacts {
    pub message: MessageRef,
    pub author: PrincipalId,
    pub thread: ThreadId,
    pub kind: Kind,
    /// `view-once` or `after-n-reads`: such content is never mirrored or relay-sealed, and a
    /// notice about it carries only `new-message` (PRD §17.6).
    pub view_limited: bool,
    /// An MLS membership commit: it has no content to export or burn, and reports only that
    /// the roster changed.
    pub commit: bool,
    pub at: Timestamp,
}

/// A held message prepared for an outbound bridge gate. The payload has already passed the
/// retention gate; a secret shows only its handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeMessage {
    pub facts: MessageFacts,
    pub payload: Payload,
    pub attachments: Vec<(u32, crate::AttachmentInfo)>,
    /// The author's sealed per-message restriction (PRD §12.9).
    pub derivative_policy: DerivativePolicy,
}

impl Endpoint {
    /// Facts about a message this endpoint holds, after the retention gate: a burned or hidden
    /// message returns the gate's typed outcome and no notice or post may follow it.
    pub async fn message_facts(&self, message: MessageRef) -> Result<MessageFacts> {
        self.run_changed(move |ctx| {
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message)
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let commit = held.status == crate::receive::MessageStatus::Commit;
            if !commit && let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
                return Err(SdkError::Outcome(outcome));
            }
            Ok(MessageFacts {
                message,
                author: held.sender,
                thread: held.header.statement.thread,
                kind: held.header.statement.kind.clone(),
                view_limited: held.header.statement.burn_class.is_per_principal(),
                commit,
                at: held.annotation.statement.delivered_at,
            })
        })
        .await
    }

    /// The content a bridge may export, after the retention gate. A view-limited message is
    /// never readable here: its view belongs to the recipient, not to a platform.
    pub async fn bridge_message(&self, message: MessageRef) -> Result<BridgeMessage> {
        self.run_changed(move |ctx| {
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
                return Err(SdkError::Outcome(outcome));
            }
            let held = crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message && held.has_content())
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let facts = MessageFacts {
                message,
                author: held.sender,
                thread: held.header.statement.thread,
                kind: held.header.statement.kind.clone(),
                view_limited: held.header.statement.burn_class.is_per_principal(),
                commit: false,
                at: held.annotation.statement.delivered_at,
            };
            if facts.view_limited {
                return Err(SdkError::Outcome(Outcome::NotVisible));
            }
            let plaintext = crate::receive::message_body(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let body = SealedBody::from_plaintext(&plaintext)?;
            let payload = match &body.payload {
                Payload::Secret(secret) => Payload::Secret(rtk_proto::SecretPayload {
                    handle: secret.handle.clone(),
                    envelopes: Vec::new(),
                    policy: Vec::new(),
                }),
                other => other.clone(),
            };
            Ok(BridgeMessage {
                facts,
                payload,
                attachments: body
                    .attachments
                    .iter()
                    .enumerate()
                    .map(|(index, attachment)| {
                        (index as u32, crate::AttachmentInfo::of(attachment))
                    })
                    .collect(),
                derivative_policy: body.derivative_policy.clone(),
            })
        })
        .await
    }

    /// Every message and membership commit of `space` after `after`, in sequence order, as
    /// non-content facts. Rows this endpoint refused, burned or holds only as history are
    /// omitted: nothing is notified or posted about them.
    pub async fn deliverable_after(
        &self,
        space: SpaceId,
        after: rtk_types::Seq,
        limit: usize,
    ) -> Result<Vec<MessageFacts>> {
        self.run(move |ctx| {
            let rows: Vec<(Vec<u8>, crate::receive::MessageRecord)> =
                ctx.tx.scan(crate::store::kind::MESSAGE, space.as_bytes())?;
            Ok(rows
                .into_iter()
                .map(|(_, record)| record)
                .filter(|record| {
                    record.reference().seq > after
                        && matches!(
                            record.status,
                            crate::receive::MessageStatus::Validated
                                | crate::receive::MessageStatus::Own
                                | crate::receive::MessageStatus::Commit
                        )
                })
                .take(limit)
                .map(|record| MessageFacts {
                    message: record.reference(),
                    author: record.sender,
                    thread: record.header.statement.thread,
                    kind: record.header.statement.kind.clone(),
                    view_limited: record.header.statement.burn_class.is_per_principal(),
                    commit: record.status == crate::receive::MessageStatus::Commit,
                    at: record.annotation.statement.delivered_at,
                })
                .collect())
        })
        .await
    }

    /// The consent projections the named authors published in `space`, as this endpoint holds
    /// them. Staleness is judged by the policy evaluator, never here.
    pub async fn consent_projections(
        &self,
        space: SpaceId,
        authors: BTreeSet<PrincipalId>,
    ) -> Result<ProjectionStore> {
        self.run(move |ctx| {
            let mut store = ProjectionStore::default();
            for author in authors {
                if let Some(projection) = ctx.tx.get::<rtk_policy::ConsentProjection>(
                    "derivative-consent",
                    &rtk_codec::to_vec(&(space, author))?,
                )? {
                    store.accept(projection)?;
                }
            }
            Ok(store)
        })
        .await
    }
}

impl Endpoint {
    /// Let the owner of a space this endpoint created run the named outbound-effect
    /// operations there (PRD §10.6, §17.6). Bridge and notify operations are registered
    /// vocabulary, not default member rights; the broker's owner role must name them before
    /// the endpoint's own native-policy intersection admits a request for them. The change is
    /// a new broker policy generation and is a no-op when the rights are already held.
    pub async fn authorize_outbound_ops(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        operations: Vec<rtk_policy::Right>,
    ) -> Result<()> {
        let change = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                if record.policy.creator != ctx.principal()? {
                    return Err(SdkError::Outcome(Outcome::PolicyDenied));
                }
                let mut policy = match ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>("native-broker-policy", space.as_bytes())?
                {
                    Some(policy) => policy,
                    None => crate::local_broker::initial_policy(&record)?,
                };
                let owner = policy
                    .roles
                    .get_mut("owner")
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                if operations.iter().all(|right| owner.contains(right)) {
                    return Ok(None);
                }
                owner.extend(operations);
                policy.generation = rtk_types::Generation(
                    policy
                        .generation
                        .0
                        .checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                );
                Ok(Some(rtk_broker::wire::PolicyChange { space, policy }))
            })
            .await?;
        let Some(change) = change else {
            return Ok(());
        };
        let _: rtk_broker::wire::AuthorityAck = client
            .request(&change, std::time::Duration::from_secs(10))
            .await?;
        self.run_changed(move |ctx| {
            ctx.tx
                .put("native-broker-policy", space.as_bytes(), &change.policy)
        })
        .await
    }
}
