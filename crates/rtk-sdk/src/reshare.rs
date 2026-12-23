//! Re-sharing history with a newcomer (PRD §7.3 "Re-share by a member", §8.8, §12.9).
//!
//! In a space whose history policy is `re-share`, a member selects messages and sends each one
//! again, addressed to the newcomers it names. The copy carries its provenance whole: the author's
//! signed header, the sequencer's annotation and the exact body the author's header commits to
//! (§9.4). The newcomer checks all of it, so the member who shares can neither change what was
//! said nor say that somebody else said it.
//!
//! What may be shared is the author's decision, and the message's own:
//! - an author's `deny`, in the message or in its published consent, refuses it. While an author's
//!   decision is unknown it counts as `within-space`, which covers a newcomer to the same space;
//! - a message addressed to named members stays with them, unless its author shares it;
//! - a view-once or read-limited message is not shared: a copy would be one more view;
//! - secrets are never shared. They are relayed under their own policy (§7.11);
//! - a typed request is not shared either: it is something to execute, not history;
//! - a copy inherits every remaining limit of the original, and burns with it. If the original
//!   quotes a message, the copy burns with that one too.
use std::collections::BTreeSet;

use rtk_proto::{
    Audience, DerivativeValue, ExternalPayload, Payload, SealedBody, SignedAnnotation, SignedHeader,
};
use rtk_types::{Kind, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, Endpoint};
use crate::outbox::{self, Compose, OutboxId};
use crate::receive::{self, MessageRecord};
use crate::space;
use crate::store::Tx;
use crate::{PreparedAttachment, Result, SdkError};

/// The `source` of a managed copy that a member shared inside its own space.
const SOURCE: &str = "ratatoskr:re-share";
const MAX_SHARED: usize = 64;

/// One message as its author sent it.
#[derive(Serialize, Deserialize)]
struct Original {
    author: PrincipalId,
    header: SignedHeader,
    annotation: SignedAnnotation,
    /// The canonical body encoding the header's commitment covers.
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

/// Where a shared message came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    pub original: MessageRef,
    pub author: PrincipalId,
    /// When the sequencer took the original.
    pub sent_at: Timestamp,
    /// Whether this endpoint knows the author's device and checked its signature. Otherwise the
    /// sequencer's word and the member who shared it name the author.
    pub author_verified: bool,
}

fn quoted(space: SpaceId, body: &SealedBody) -> Option<MessageRef> {
    body.reply_to
        .filter(|target| body.quote.is_some() && target.space == space)
}

/// Whether the message is history that can be shared at all, whoever asks.
fn shareable(
    policy: &rtk_mls::HistoryPolicy,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<()> {
    let header = &header.statement;
    policy
        .check_reshare(header)
        .map_err(|error| SdkError::Outcome(rtk_types::HasOutcome::outcome(&error)))?;
    let copy = matches!(&body.payload, Payload::External(value) if value.source == SOURCE);
    if header.burn_class.is_per_principal()
        || copy
        || !matches!(
            header.kind,
            Kind::Text
                | Kind::Notice
                | Kind::Progress
                | Kind::Result
                | Kind::DefectReport
                | Kind::External
        )
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// The author's decision about a copy for somebody who may read the space (§12.9).
fn author_allows(ctx: &Ctx<'_>, held: &MessageRecord, body: &SealedBody) -> Result<()> {
    let header = &held.header.statement;
    if held.sender == ctx.principal()? {
        return Ok(());
    }
    if header.audience != Audience::ThreadSubscribers {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    let record = space::load(ctx.tx, header.space)?;
    crate::governance::derivative_narrowing_gate(ctx, &record, held.sender, header.thread)?;
    // A tightening stands however old it is. Without one the author's default applies.
    let published = crate::derivation::projection(ctx.tx, header.space, held.sender)?
        .map_or(DerivativeValue::WithinSpace, |projection| projection.value);
    if rtk_policy::evaluate_within_space_derivative(body.derivative_policy.cross_post, published)
        != rtk_policy::DerivativeExportDecision::Allowed
    {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    Ok(())
}

/// The body the header commits to, or a refusal.
fn committed(header: &SignedHeader, bytes: &[u8]) -> Result<SealedBody> {
    let mut framed = Vec::with_capacity(bytes.len() + 10);
    rtk_codec::write_bytes(&mut framed, bytes);
    let body = SealedBody::from_plaintext(&framed)?;
    let commitment = rtk_crypto::commit(
        &body.franking_key,
        &header.statement.commitment_input()?,
        bytes,
    );
    if commitment != header.statement.content_commitment
        || body.payload.kind() != header.statement.kind
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(body)
}

fn compose(ctx: &mut Ctx<'_>, source: MessageRef, to: &BTreeSet<PrincipalId>) -> Result<Compose> {
    crate::dispatch::retention_gate(ctx, source)?.map_err(SdkError::Outcome)?;
    let held = receive::held(ctx.tx, source)?;
    if !held.has_content() || held.reference() != source {
        return Err(Outcome::NotVisible.into());
    }
    let body = receive::held_body(ctx.tx, &held)?;
    let record = space::load(ctx.tx, source.space)?;
    shareable(&record.group.history, &held.header, &body)?;
    author_allows(ctx, &held, &body)?;
    // The stored body lost its quote when the quoted message burned: what is left is not what the
    // author signed, and what is missing must not travel.
    let bytes = body.encode()?.to_vec();
    if committed(&held.header, &bytes).is_err() {
        return Err(Outcome::TargetBurned.into());
    }
    let mut compose = Compose::new(
        source.space,
        held.header.statement.thread,
        Payload::External(ExternalPayload {
            source: SOURCE.into(),
            event_id: source.seq.0.to_string(),
            content: rtk_codec::to_vec(&Original {
                author: held.sender,
                header: held.header.clone(),
                annotation: held.annotation.clone(),
                body: bytes,
            })?,
            received_at: ctx.now,
        }),
    );
    compose.audience = Audience::Principals(to.clone());
    compose.derived_from.insert(source);
    // Without a trigger or class of its own, the copy takes the original's (§8.8).
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: Default::default(),
        hide_until_floor: held.header.statement.burn_class.hide_until_floor,
    });
    compose.derivative_policy = body.derivative_policy.clone();
    // Same space, same readers: the attachments keep their keys and their stored ciphertext.
    compose.attachments = body
        .attachments
        .iter()
        .map(|attachment| PreparedAttachment::shared(source, attachment))
        .collect();
    Ok(compose)
}

fn original(body: &SealedBody) -> Result<Option<Original>> {
    match &body.payload {
        Payload::External(value) if value.source == SOURCE => {
            Ok(Some(rtk_codec::from_slice(&value.content)?))
        }
        _ => Ok(None),
    }
}

/// Check a shared message as it arrives, and tie its copy to what it burns with. A copy that
/// fails is refused like any other message.
pub(crate) fn record(ctx: &Ctx<'_>, copy: MessageRef, body: &SealedBody) -> Result<()> {
    let Some(original) = original(body)? else {
        return Ok(());
    };
    let annotated = original.annotation.verify(&ctx.inner.trust.broker)?;
    let source = annotated.message_ref();
    if source.space != copy.space
        || original.header.statement.space != copy.space
        || source.header_digest != original.header.digest()?
        || source.seq >= copy.seq
    {
        return Err(Outcome::TargetMismatch.into());
    }
    let inner = committed(&original.header, &original.body)?;
    let record = space::load(ctx.tx, copy.space)?;
    shareable(&record.group.history, &original.header, &inner)?;
    author(ctx.tx, &original)?;
    for source in std::iter::once(source).chain(quoted(copy.space, &inner)) {
        if crate::facts::burn_notice(ctx.tx, source.space, source.seq)?.is_some() {
            return Err(Outcome::TargetBurned.into());
        }
        crate::derivation::record_copy(ctx, source, copy)?;
    }
    Ok(())
}

/// Whether this endpoint knows the author's device and the header is that device's. A device it
/// knows as somebody else's, or a signature that fails, refuses the copy.
fn author(tx: &Tx<'_>, original: &Original) -> Result<bool> {
    let device = original.header.statement.sender_device;
    match crate::facts::principal_of(tx, device)? {
        None => Ok(false),
        Some(known) if known != original.author => Err(Outcome::SignatureInvalid.into()),
        Some(_) => match crate::facts::historical_key(tx, device, &original.header)? {
            Some(_) => Ok(true),
            None => Err(Outcome::SignatureInvalid.into()),
        },
    }
}

/// Whose decision about derivatives a message carries: the author's, also for a shared copy.
pub(crate) fn decides(body: &SealedBody, sender: PrincipalId) -> Result<PrincipalId> {
    Ok(original(body)?.map_or(sender, |original| original.author))
}

/// What the author of a shared copy wrote, for a further managed copy that renders it.
pub(crate) fn payload(value: &ExternalPayload) -> Option<Payload> {
    let original: Original = (value.source == SOURCE)
        .then(|| rtk_codec::from_slice(&value.content).ok())
        .flatten()?;
    Some(committed(&original.header, &original.body).ok()?.payload)
}

/// The original behind a shared copy, for the surfaces that show it.
pub(crate) fn open(tx: &Tx<'_>, body: &SealedBody) -> Result<Option<(SealedBody, Provenance)>> {
    let Some(original) = original(body)? else {
        return Ok(None);
    };
    let annotated = &original.annotation.statement;
    let provenance = Provenance {
        original: annotated.message_ref(),
        author: original.author,
        sent_at: annotated.delivered_at,
        author_verified: author(tx, &original)?,
    };
    Ok(Some((
        committed(&original.header, &original.body)?,
        provenance,
    )))
}

impl Endpoint {
    /// Share `messages` of one space with `newcomers`, who are members of it. Either every
    /// message is queued or none is. A retry under the same `key` and `intent` returns the copies
    /// of the first call.
    pub async fn reshare(
        &self,
        messages: Vec<MessageRef>,
        newcomers: BTreeSet<PrincipalId>,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<Vec<OutboxId>> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            let Some(space) = messages.first().map(|message| message.space) else {
                return Err(Outcome::Malformed.into());
            };
            if messages.len() > MAX_SHARED
                || messages.iter().any(|message| message.space != space)
                || newcomers.is_empty()
                || newcomers.contains(&me)
            {
                return Err(Outcome::Malformed.into());
            }
            let members = space::roster(ctx, space)?;
            if newcomers
                .iter()
                .any(|newcomer| members.iter().all(|member| member.principal != *newcomer))
            {
                return Err(Outcome::NotAdmitted.into());
            }
            messages
                .into_iter()
                .map(|message| {
                    let digest =
                        rtk_proto::tagged_digest("ratatoskr.sdk.re-share", &(key, message))?;
                    let mut each = [0; 16];
                    each.copy_from_slice(&digest[..16]);
                    let each = RequestId::from_bytes(each);
                    outbox::submit_idempotent(ctx, space, each, intent, |ctx| {
                        let compose = compose(ctx, message, &newcomers)?;
                        let id = outbox::queue(ctx, compose)?;
                        // A burn that comes before the copy leaves takes the copy with it.
                        crate::derivation::track_draft(ctx, id, message)?;
                        Ok(id)
                    })
                })
                .collect()
        })
        .await
    }
}
