//! Transparent spaces at the endpoint (§6.2, §3.4, §6.4): which kind of space this is, and the
//! only place where a message's content is put in the clear.
//!
//! A transparent space is an MLS group like any other. Its members are admitted, removed and
//! ordered by it, and it still encrypts the space's keys, its state and its secrets
//! ([`rtk_proto::travels_clear`]). What members say to each other travels as a
//! [`ClearMessage`], which the broker reads and every member can check as strictly as an MLS
//! message.
//!
//! Whether a space is transparent is part of its GroupContext from its creation: every member
//! computes with the same answer or is not in the group, no commit changes it
//! ([`rtk_mls::GroupPolicy::is_transparent`]), and what the broker says about it is never asked.
//! The signed policy, which people are shown, has to say the same.

use rtk_mls::{Group, GroupPolicy};
use rtk_proto::{ClearMessage, DeviceCertificate, SignedHeader, travels_clear};
use rtk_types::{Confidentiality, DeviceId, Discoverability, Kind, Outcome, SpaceId};

use crate::endpoint::{Ctx, with_mls_read};
use crate::error::{Result, SdkError};
use crate::outbox::OutboxEntry;
use crate::space::{SpacePolicy, SpaceRecord};

/// The clear messages taken in the current epoch of a space, by header digest.
const TAKEN: &str = "clear-message-taken";
/// The last outbox position of a space when somebody else made it public.
const BEFORE_PUBLIC: &str = "outbox-before-public";

/// Make `group`, which does not exist yet, require what `policy` says of it.
pub(crate) fn require(policy: &SpacePolicy, group: &mut GroupPolicy) -> Result<()> {
    let id = rtk_types::capabilities::SPACE_TRANSPARENT
        .parse()
        .map_err(|_| SdkError::Invalid("capability id"))?;
    match policy.policy.confidentiality {
        Confidentiality::Transparent => group.required.insert(id),
        Confidentiality::Sealed => group.required.remove(&id),
    };
    Ok(())
}

/// The policy people are shown says what the group does.
pub(crate) fn check_agreement(policy: &SpacePolicy, group: &GroupPolicy) -> Result<()> {
    let shown = policy.policy.confidentiality == Confidentiality::Transparent;
    if shown != group.is_transparent() {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}

/// Whether anyone can read what is said in a space with this policy: it is transparent and Listed.
pub(crate) fn is_public(policy: &SpacePolicy) -> bool {
    policy.policy.confidentiality == Confidentiality::Transparent
        && policy.policy.discoverability == Discoverability::Listed
}

/// `space` took the policy `next` in place of `before`, by a change that `author` made. Whoever
/// did not make a space public themselves is told before they send there again (`send_gate`), and
/// what they wrote for it before and have not sent waits for that decision: listing a space
/// publishes only what is said after it.
pub(crate) fn policy_changed(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (before, next): (&SpacePolicy, &SpacePolicy),
    author: DeviceId,
) -> Result<()> {
    if !is_public(next) {
        return ctx.tx.delete(BEFORE_PUBLIC, space.as_bytes());
    }
    // This device's own change left after everything it had written before.
    if is_public(before) || author == ctx.inner.device {
        return Ok(());
    }
    ask(ctx, space)
}

/// This device became a member of `space`, or is one again, under the policy `now`. `known` is the
/// policy its human confirmed or it was in the space with, if there is one. A space that is public
/// now and was not then is told like one that became public before this device's eyes.
pub(crate) fn joined(
    ctx: &Ctx<'_>,
    space: SpaceId,
    known: Option<&SpacePolicy>,
    now: &SpacePolicy,
) -> Result<()> {
    if is_public(now) && !known.is_some_and(is_public) {
        return ask(ctx, space);
    }
    Ok(())
}

fn ask(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    let last = crate::outbox::entries(ctx.tx, space)?
        .last()
        .map_or(0, |entry| entry.order);
    hold_through(ctx, space, last)
}

pub(crate) fn hold_through(ctx: &Ctx<'_>, space: SpaceId, last: u64) -> Result<()> {
    ctx.tx.put(BEFORE_PUBLIC, space.as_bytes(), &last)
}

/// Whether `space` is public without this device's human having decided about it, or its agent
/// having been told.
pub(crate) fn went_public(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    ctx.tx.exists(BEFORE_PUBLIC, space.as_bytes())
}

/// What this device wrote for `space` before it became public, would send in the clear, and has
/// not sent, in its order.
pub(crate) fn unpublished(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<OutboxEntry>> {
    let Some(last) = ctx.tx.get::<u64>(BEFORE_PUBLIC, space.as_bytes())? else {
        return Ok(Vec::new());
    };
    let mut entries = crate::outbox::entries(ctx.tx, space)?;
    entries.retain(|entry| entry.order <= last && travels_clear(&entry.meta.kind));
    Ok(entries)
}

/// This device's human decided about the space that [`went_public`].
pub(crate) fn publish_decided(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    ctx.tx.delete(BEFORE_PUBLIC, space.as_bytes())
}

/// Frame the padded body `header` commits to for its space's current epoch: MLS ciphertext, or,
/// for a kind that travels that way in a transparent space, in the clear. Nothing else in this
/// library puts content in the clear, and this does so only on the word of the GroupContext.
pub(crate) fn frame(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    header: &SignedHeader,
    padded: &[u8],
) -> Result<Vec<u8>> {
    let group = Group::from_space(space);
    let keys = ctx.inner.keys();
    if !travels(&crate::space::load(ctx.tx, space)?, &header.statement.kind)? {
        let mut frame = crate::endpoint::with_space_mls(ctx, space, |p, v| {
            Ok(group.encrypt(p, keys.mls(), header, padded, v)?)
        })?;
        header.bind_frame(keys.signing(), &mut frame)?;
        return Ok(frame);
    }
    let state = with_mls_read(ctx, |p, v| Ok(group.info(p, v)?))?;
    if !state.policy.is_transparent() {
        return Err(crate::store::corrupt(
            "a sealed group recorded as transparent",
        ));
    }
    Ok(ClearMessage::sign(header, state.epoch, padded.to_vec(), keys.signing())?.encode()?)
}

/// Whether a message of `kind` travels in the clear in this space. This is the one rule by which
/// this library sends, takes and shows a message: it asks the group, whose policy the record holds
/// as the GroupContext states it, and the kind the sender signed. What the content looks like is
/// never asked; content in the other form is refused.
pub(crate) fn travels(record: &SpaceRecord, kind: &Kind) -> Result<bool> {
    check_agreement(&record.policy, &record.group)?;
    Ok(record.group.is_transparent() && travels_clear(kind))
}

/// The epoch the content of a message of `kind` was framed in, read in the form it has to have
/// here. This is also the last check before a message leaves: content in the other form fails.
pub(crate) fn epoch(record: &SpaceRecord, header: &SignedHeader, content: &[u8]) -> Result<u64> {
    let content = header.frame_content(content)?;
    Ok(if travels(record, &header.statement.kind)? {
        ClearMessage::decode(content)?.epoch()
    } else {
        rtk_mls::Envelope::decode(content)?.epoch
    })
}

/// Open a clear message another device sent, with the checks MLS makes of a ciphertext: its
/// sender holds a leaf of the group in this epoch and signed the message for this space and epoch
/// with that leaf's key, and it was not taken before.
pub(crate) fn open(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    header: &SignedHeader,
    content: &[u8],
) -> Result<(Vec<u8>, DeviceCertificate)> {
    let message = ClearMessage::decode(content)?;
    let state = with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?))?;
    let sender = state
        .members
        .into_iter()
        .find(|member| {
            member.device == header.statement.sender_device
                && header.verify(&member.device_key).is_ok()
        })
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    message.open(header, &sender.device_key)?;
    if message.epoch() != state.epoch {
        return Err(Outcome::EpochStale.into());
    }
    // Only this epoch's messages can come again, so only they are remembered.
    let mut key = [space.as_bytes().as_slice(), &state.epoch.to_be_bytes()].concat();
    if ctx.tx.scan_after::<()>(TAKEN, &key, None, 1)?.is_empty() {
        ctx.tx.delete_prefix(TAKEN, space.as_bytes())?;
    }
    key.extend_from_slice(header.digest()?.as_bytes());
    if ctx.tx.exists(TAKEN, &key)? {
        return Err(Outcome::HeaderMismatch.into());
    }
    ctx.tx.put(TAKEN, &key, &())?;
    Ok((message.plaintext().to_vec(), sender))
}

#[cfg(feature = "test-support")]
impl crate::Endpoint {
    /// Test support: this device's signature on `policy` as the policy of `space`, whatever it
    /// says, as a modified client would give it.
    pub async fn sign_policy_regardless(
        &self,
        space: SpaceId,
        policy: SpacePolicy,
    ) -> Result<rtk_proto::Signed<crate::space::PolicyStatement>> {
        self.run(move |ctx| {
            let mut statement = crate::space::load(ctx.tx, space)?
                .policy_statement
                .statement;
            statement.digest = crate::space::policy_digest(&policy)?;
            Ok(rtk_proto::Signed::sign(
                statement,
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }

    /// Test support: seal what `header` commits to under MLS, also where it has to travel in the
    /// clear, as a modified client would.
    pub async fn seal_regardless(&self, header: SignedHeader, padded: Vec<u8>) -> Result<Vec<u8>> {
        self.run(move |ctx| {
            let keys = ctx.inner.keys();
            crate::endpoint::with_mls(ctx, |p, v| {
                Ok(Group::from_space(header.statement.space).encrypt(
                    p,
                    keys.mls(),
                    &header,
                    &padded,
                    v,
                )?)
            })
        })
        .await
    }
}
