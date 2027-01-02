//! Whether a secret that somebody was given still stands (PRD §7.11 "Revoke and burn", §3.9, §4.7,
//! §8.5).
//!
//! A creator can revoke a secret, burn its message, rotate it to others, leave the space or lose
//! the device that made it. Every member records what tells these ends, from the space's sequenced
//! log and its authority feed, in the transaction that applies each item, whether or not it holds
//! the secret:
//!
//! | Fact | Written |
//! |---|---|
//! | [`GIVEN`]: which message gave which generation of a handle | for each `secret` message whose statement names its author, its sending device, its space and its handle, before this member's own rules judge it |
//! | [`SINCE`]: at which position a device came into the space | with every change of the roster; on joining, everybody starts at the position of the join |
//! | [`REVOKED`]: the handle, or its generations up to one, ended | from the authority feed, by who asked, and from the creator's own word in the space ([`crate::secret_word`]). Before a creator sends the next generation it has the one before ended in the journal, so a holder learns of it also where it cannot read the message |
//! | [`READ`]: up to which time this device knows both the feed and the log | with every complete feed snapshot |
//!
//! The feed is only as complete as the broker says. So a secret that another device gave also needs
//! the recent word of the device that made it ([`crate::secret_word::vouched`]).
//!
//! [`standing`] decides from them, for every acceptance, use, reveal, listing and clean-up, and its
//! answer is never stored. Whatever ended stays ended: each of its conditions stays true once it
//! is, so a holder may delete what is over.
use crate::endpoint::{Ctx, with_mls_read};
use crate::space::{SpaceRecord, SpaceState};
use crate::store::seq_key;
use crate::{Endpoint, Result, SdkError};
use rtk_broker::wire::SecretRevocationAck;
use rtk_proto::{SecretAuthority, SecretPayload};
use rtk_types::{
    DeviceId, Generation, MessageRef, Outcome, PrincipalId, Received, SecretHandleId, Seq, SpaceId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const GIVEN: &str = "secret-given";
/// The key of the gift a message brought, by the message's place in the log.
const DELIVERED: &str = "secret-delivered";
const GIVEN_IN: &str = "secret-given-in";
const SINCE: &str = "secret-member-since";
const READ: &str = "secret-read-through";
const REVOKED: &str = "secret-revoked-by";

pub use rtk_proto::{SecretEnd, SecretGift};

/// A gift as its message brought it, with the devices the message has an envelope for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GivenSecret {
    #[serde(default)]
    pub onward: bool,
    pub message: MessageRef,
    pub gift: SecretGift,
    pub recipients: BTreeSet<DeviceId>,
}

/// Whether a secret may be used here now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretStanding {
    /// It stood at `as_of`, by the feed and the log.
    Stands {
        as_of: Timestamp,
    },
    /// This device cannot tell now: an end could have been missed, or the device that made the
    /// secret has not said for days that it stands. So the secret waits.
    Unknown,
    Ended(SecretEnd),
}

/// Up to when this device has read a space's authority feed and its log.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct ReadThrough {
    proven: Option<Received>,
    /// The time and the log's head of a feed snapshot whose log positions are not all applied.
    pending: Option<(Received, Seq)>,
}
impl ReadThrough {
    fn at(&self, cursor: Seq) -> Option<Received> {
        match self.pending {
            Some((at, head)) if head <= cursor => Some(at),
            _ => self.proven,
        }
    }
}

fn given_key(gift: &SecretGift, seq: Seq) -> Vec<u8> {
    [
        gift.handle.as_bytes().as_slice(),
        gift.space.as_bytes(),
        &gift.generation.0.to_be_bytes(),
        &seq.0.to_be_bytes(),
    ]
    .concat()
}
fn device_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}
fn revocation_key(space: SpaceId, handle: SecretHandleId, issuer: PrincipalId) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        handle.as_bytes(),
        issuer.as_bytes(),
    ]
    .concat()
}

/// A transfer references the creator's original message. It must never
/// become another root, so burning a copy cannot end the original.
pub(crate) fn original(ctx: &Ctx<'_>, authority: &SecretAuthority) -> Result<Option<GivenSecret>> {
    let gift = SecretGift::new(authority, ctx.now)?;
    Ok(gifts(ctx, gift.space, gift.handle)?
        .into_iter()
        .find(|root| {
            root.onward
                && root.gift
                    == SecretGift {
                        expires: root.gift.expires,
                        ..gift
                    }
        }))
}

pub(crate) fn delivery_in(ctx: &Ctx<'_>, message: MessageRef) -> Result<Option<GivenSecret>> {
    if let Some(root) = gift_in(ctx, message)? {
        return Ok(Some(root));
    }
    let copy: Option<GivenSecret> = ctx
        .tx
        .get(DELIVERED, &seq_key(message.space, message.seq))?;
    Ok(copy.filter(|item| item.message == message))
}

/// Record a root or a delivery whose end is still determined by the root.
pub(crate) fn given(
    ctx: &Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    device: DeviceId,
    payload: &SecretPayload,
) -> Result<()> {
    let Some(authority) = &payload.authority else {
        return Ok(());
    };
    let gift = SecretGift::new(&authority.statement, payload.handle.expiry())?;
    if gift.handle != payload.handle.id() {
        return Ok(());
    }
    let recipients: BTreeSet<_> = payload.envelopes.iter().map(|to| to.device).collect();
    let onward = authority.statement.onward.is_some();
    if gift.creator != sender
        || gift.device != device
        || gift.space != message.space
        || (onward && original(ctx, &authority.statement)?.is_some())
    {
        if !onward || !recipients.contains(&ctx.inner.device) {
            return Ok(());
        }
        let root = original(ctx, &authority.statement)?;
        let foreign = gift.space != message.space
            && root.is_none()
            && authority
                .statement
                .onward
                .as_ref()
                .is_some_and(|ids| ids.contains(&ctx.inner.device));
        if foreign
            || root.is_some_and(|root| gift.expires <= root.gift.expires)
                && stayed(
                    ctx,
                    gift.space,
                    (ctx.principal()?, ctx.inner.device),
                    gift.after,
                )?
        {
            if foreign {
                crate::secret_proof::arrived(ctx, gift, message, device, payload)?;
            }
            ctx.tx.put(
                DELIVERED,
                &seq_key(message.space, message.seq),
                &GivenSecret {
                    message,
                    gift,
                    recipients,
                    onward,
                },
            )?;
        }
        return Ok(());
    }
    if authority
        .statement
        .onward
        .as_ref()
        .is_some_and(|ids| !ids.is_empty())
    {
        crate::secret_proof::root(ctx, message, payload)?;
    }
    crate::secret_audit::given(ctx, gift, payload)?;
    let key = given_key(&gift, message.seq);
    ctx.tx
        .put(GIVEN_IN, &seq_key(message.space, message.seq), &key)?;
    ctx.tx.put(
        GIVEN,
        &key,
        &GivenSecret {
            onward,
            message,
            gift,
            recipients,
        },
    )
}

/// Follow a change of the roster at `seq` that left `members`. A device in `adds` came in there,
/// also where the same commit took its earlier leaf out (§4.6). Both go by place.
pub(crate) fn roster_changed(
    ctx: &Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    members: &[rtk_proto::DeviceCertificate],
    adds: &[DeviceId],
) -> Result<()> {
    let known: Vec<(Vec<u8>, Seq)> = ctx.tx.scan(SINCE, space.as_bytes())?;
    let current: BTreeSet<_> = members
        .iter()
        .map(|member| device_key(space, member.device))
        .collect();
    for (key, _) in known.iter().filter(|(key, _)| !current.contains(key)) {
        ctx.tx.delete(SINCE, key)?;
    }
    let known: BTreeSet<_> = known.into_iter().map(|(key, _)| key).collect();
    for member in members {
        let key = device_key(space, member.device);
        if adds.contains(&member.device) || !known.contains(&key) {
            ctx.tx.put(SINCE, &key, &seq)?;
        }
    }
    Ok(())
}

/// This device came into the space, or founded it, at `seq`: it knows of nobody's earlier stay.
pub(crate) fn joined(ctx: &mut Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let members = with_mls_read(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(space).info(p, v)?.members)
    })?;
    ctx.tx.delete_prefix(SINCE, space.as_bytes())?;
    ctx.tx.delete(READ, space.as_bytes())?;
    crate::secret_word::joined(ctx.tx, space)?;
    let here = crate::chain::placed(ctx.tx, space, &members)?;
    roster_changed(ctx, space, seq, &here, &[])
}

/// Record that the authority feed of `space` was applied as it stood at `at`, when the space's log
/// went up to `head`.
pub(crate) fn read_through(ctx: &Ctx<'_>, space: SpaceId, at: Timestamp, head: Seq) -> Result<()> {
    let Some(record) = crate::space::find(ctx.tx, space)? else {
        return Ok(());
    };
    let read: ReadThrough = ctx.tx.get(READ, space.as_bytes())?.unwrap_or_default();
    ctx.tx.put(
        READ,
        space.as_bytes(),
        &ReadThrough {
            proven: read.at(record.cursor),
            pending: Some((Received::new(at, ctx.clock, ctx.inner.clock.uptime()), head)),
        },
    )
}

/// Whether `read` is no older than a revocation may be when it is acted on (§3.9). A clock that was
/// set back makes nothing younger, and what was read before this machine started again is too old.
fn recent(ctx: &Ctx<'_>, read: Received) -> Result<bool> {
    let bound = ctx.bounds()?.revocation_feed_freshness();
    Ok(read.is_fresh(ctx.now, ctx.inner.clock.uptime(), bound))
}

/// The time to judge a use in `space` by: this device's own, or later where more has passed since
/// the space's feed was read.
fn time(ctx: &Ctx<'_>, space: SpaceId) -> Result<Timestamp> {
    let read: ReadThrough = ctx.tx.get(READ, space.as_bytes())?.unwrap_or_default();
    Ok(read
        .pending
        .and_then(|(read, _)| read.time(ctx.now, ctx.inner.clock.uptime()))
        .unwrap_or(ctx.now))
}

/// A complete, recent read, dated by the feed rather than the forwarding device.
pub(crate) fn read_at(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Timestamp>> {
    let Some(record) = crate::space::find(ctx.tx, space)? else {
        return Ok(None);
    };
    if !crate::rejoin::reads_feeds(ctx, &record)? {
        return Ok(None);
    }
    let read: ReadThrough = ctx.tx.get(READ, space.as_bytes())?.unwrap_or_default();
    match read.at(record.cursor) {
        Some(read) if recent(ctx, read)? => Ok(Some(read.at())),
        _ => Ok(None),
    }
}

/// Whether this device has read the feed and the log of `record`'s space lately.
pub(crate) fn read_lately(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
    let read: ReadThrough = ctx
        .tx
        .get(READ, record.space.as_bytes())?
        .unwrap_or_default();
    match read.at(record.cursor) {
        Some(read) => recent(ctx, read),
        None => Ok(false),
    }
}

/// Record that `issuer` ended `handle` in `space`, whole or only its generations up to `through`.
/// It counts only from the creator.
pub(crate) fn revoked(
    ctx: &Ctx<'_>,
    space: SpaceId,
    handle: SecretHandleId,
    issuer: PrincipalId,
    through: Option<Generation>,
) -> Result<()> {
    let key = revocation_key(space, handle, issuer);
    let known: Option<Option<Generation>> = ctx.tx.get(REVOKED, &key)?;
    let through = match (known, through) {
        (Some(None), _) | (_, None) => None,
        (Some(Some(known)), Some(new)) => Some(known.max(new)),
        (None, new) => new,
    };
    ctx.tx.put(REVOKED, &key, &through)
}

/// This device ends `handle` of its own principal's, whole or only up to `through`, and says so.
fn withdraw(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    handle: SecretHandleId,
    through: Option<Generation>,
) -> Result<()> {
    revoked(ctx, space, handle, ctx.principal()?, through)?;
    crate::secret_word::ended_here(ctx, space, handle)?;
    // Outside the space it goes first, and by itself.
    crate::secret_proof::ends(ctx, Some(space))?;
    crate::secret_word::give(ctx, space).map(drop)
}

pub(crate) fn policy_burn(expires: Timestamp) -> rtk_proto::HeaderBurnClass {
    rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime { at: expires }]),
        hide_until_floor: false,
    }
}

/// Does the message burn end the handle? The §8.4 policy deadline erases the
/// message through the normal retention gate but ends only its own generation.
/// Independent burn notices (including an explicit burn) still end the handle.
pub(crate) fn burned(ctx: &Ctx<'_>, given: &GivenSecret, gift: &SecretGift) -> Result<bool> {
    let message = given.message;
    let key = seq_key(message.space, message.seq);
    let pending = ctx
        .tx
        .get::<rtk_proto::BurnNotice>("native-burn-pending", &key)?;
    let notice = crate::facts::burn_notice(ctx.tx, message.space, message.seq)?;
    let erased = crate::dispatch::retention_gate(ctx, message)? == Err(Outcome::TargetBurned);
    if !erased && pending.is_none() && notice.is_none() {
        return Ok(false);
    }
    if ctx.now >= gift.expires
        && given.gift == *gift
        && pending
            .iter()
            .chain(&notice)
            .all(|burn| burn.trigger_class == rtk_proto::BurnTriggerClass::TimeBased)
        && let Some(held) = crate::receive::message(ctx.tx, message.space, message.seq)?
        && held.header.statement.burn_class == policy_burn(gift.expires)
    {
        return Ok(false);
    }
    Ok(true)
}

/// Every gift of `handle` its creator made in `space`, oldest generation first.
pub(crate) fn gifts(
    ctx: &Ctx<'_>,
    space: SpaceId,
    handle: SecretHandleId,
) -> Result<Vec<GivenSecret>> {
    let prefix = [handle.as_bytes().as_slice(), space.as_bytes()].concat();
    Ok(ctx
        .tx
        .scan(GIVEN, &prefix)?
        .into_iter()
        .map(|(_, given)| given)
        .collect())
}

/// Whether and why `gift` is over. `given` holds every gift of its handle.
pub(crate) fn end(
    ctx: &Ctx<'_>,
    gift: &SecretGift,
    given: &[GivenSecret],
) -> Result<Option<SecretEnd>> {
    // Burning a later generation burns the ones before it as well: what a holder that missed the
    // rotation still has goes with them.
    let mut gone = false;
    for since in given
        .iter()
        .filter(|other| other.gift.generation >= gift.generation)
    {
        gone |= burned(ctx, since, gift)?;
    }
    let revocation = revocation_key(gift.space, gift.handle, gift.creator);
    let through: Option<Option<Generation>> = ctx.tx.get(REVOKED, &revocation)?;
    if through == Some(None) {
        return Ok(Some(SecretEnd::Revoked {
            burned: gone || ctx.now >= gift.expires,
        }));
    }
    if through
        .flatten()
        .is_some_and(|last| last >= gift.generation)
        || given
            .iter()
            .any(|other| other.gift.generation > gift.generation)
    {
        return Ok(Some(SecretEnd::Replaced));
    }
    if gone {
        return Ok(Some(SecretEnd::Burned));
    }
    if ctx.now >= gift.expires {
        return Ok(Some(SecretEnd::Expired));
    }
    if crate::space::find(ctx.tx, gift.space)?
        .is_none_or(|record| record.state == SpaceState::Removed)
    {
        return Ok(Some(SecretEnd::Outside));
    }
    // What this device made itself is its own through a restore; only its copies elsewhere end
    // with its stay.
    if !made_here(ctx, gift)? && !stayed(ctx, gift.space, (gift.creator, gift.device), gift.after)?
    {
        return Ok(Some(SecretEnd::CreatorAway));
    }
    Ok(None)
}

/// Whether the `device` of `principal` has been in `space` without a break since it had read the log
/// up to `after`.
pub(crate) fn stayed(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (principal, device): (PrincipalId, DeviceId),
    after: Seq,
) -> Result<bool> {
    let slot = crate::chain::slot(ctx.tx, space, principal, device)?;
    let since: Option<Seq> = ctx.tx.get(SINCE, &device_key(space, slot))?;
    Ok(since.is_some_and(|since| since <= after))
}

/// Whether this device made the secret, and not another person's with the same number.
pub(crate) fn made_here(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<bool> {
    Ok(gift.device == ctx.inner.device && gift.creator == ctx.principal()?)
}

pub(crate) fn standing(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<SecretStanding> {
    if let Some(standing) = crate::secret_proof::standing(ctx, gift)? {
        return Ok(standing);
    }
    let resolved = crate::secret_proof::source(ctx, *gift)?;
    let gift = &resolved;
    let given = gifts(ctx, gift.space, gift.handle)?;
    if let Some(end) = end(ctx, gift, &given)? {
        return Ok(SecretStanding::Ended(end));
    }
    let record: SpaceRecord = crate::space::load(ctx.tx, gift.space)?;
    if !crate::sequencer::followed(ctx, gift.space)? || !crate::rejoin::reads_feeds(ctx, &record)? {
        return Ok(SecretStanding::Unknown);
    }
    let read: ReadThrough = ctx.tx.get(READ, gift.space.as_bytes())?.unwrap_or_default();
    let read_at = if made_here(ctx, gift)? {
        // Whatever ends this device's own secret is in the feed.
        read.pending.map(|(at, _)| at)
    } else {
        read.at(record.cursor)
    };
    Ok(match read_at {
        Some(read)
            if recent(ctx, read)?
                && (made_here(ctx, gift)? || crate::secret_word::vouched(ctx, gift)?) =>
        {
            SecretStanding::Stands { as_of: read.at() }
        }
        _ => SecretStanding::Unknown,
    })
}

/// Whether a `secret` message that still waits to be sent gives what is over already: every reader
/// would find it so.
pub(crate) fn over_unsent(ctx: &Ctx<'_>, payload: &SecretPayload) -> Result<bool> {
    let Some(authority) = &payload.authority else {
        return Ok(false);
    };
    let gift = SecretGift::new(&authority.statement, payload.handle.expiry())?;
    let gift = crate::secret_proof::source(ctx, gift)?;
    let elsewhere = payload.envelopes.iter().any(|to| to.device != gift.device);
    Ok(
        end(ctx, &gift, &gifts(ctx, gift.space, gift.handle)?)?.is_some()
            || elsewhere && !stayed(ctx, gift.space, (gift.creator, gift.device), gift.after)?,
    )
}

/// The time at which `gift` stood last, or the refusal of a use: `secret-use-denied` once it is
/// over, `policy-input-stale` while that cannot be told.
pub(crate) fn require(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<Timestamp> {
    match standing(ctx, gift)? {
        SecretStanding::Stands { as_of } => Ok(as_of),
        SecretStanding::Unknown => Err(Outcome::PolicyInputStale.into()),
        SecretStanding::Ended(_) => Err(Outcome::SecretUseDenied { reason: None }.into()),
    }
}

/// The gift `message` brought, where it brought one.
pub(crate) fn gift_in(ctx: &Ctx<'_>, message: MessageRef) -> Result<Option<GivenSecret>> {
    let key: Option<Vec<u8>> = ctx.tx.get(GIVEN_IN, &seq_key(message.space, message.seq))?;
    let Some(key) = key else {
        return Ok(None);
    };
    let given: Option<GivenSecret> = ctx.tx.get(GIVEN, &key)?;
    Ok(given.filter(|given| given.message == message))
}

/// Every gift `creator` made in `space`, by handle, each handle's oldest generation first.
pub(crate) fn given_by(
    ctx: &Ctx<'_>,
    space: SpaceId,
    creator: PrincipalId,
) -> Result<BTreeMap<SecretHandleId, Vec<GivenSecret>>> {
    let all: Vec<(Vec<u8>, GivenSecret)> = ctx.tx.scan(GIVEN, &[])?;
    let mut handles: BTreeMap<SecretHandleId, Vec<GivenSecret>> = BTreeMap::new();
    for (_, given) in all {
        if given.gift.space == space && given.gift.creator == creator {
            handles.entry(given.gift.handle).or_default().push(given);
        }
    }
    Ok(handles)
}

/// The spaces `creator` gave a secret in.
pub(crate) fn spaces_given_in(ctx: &Ctx<'_>, creator: PrincipalId) -> Result<BTreeSet<SpaceId>> {
    let all: Vec<(Vec<u8>, GivenSecret)> = ctx.tx.scan(GIVEN, &[])?;
    Ok(all
        .into_iter()
        .filter(|(_, given)| given.gift.creator == creator)
        .map(|(_, given)| given.gift.space)
        .collect())
}

/// The newest gift of each handle `creator` made in `space` that is not over.
fn current(ctx: &Ctx<'_>, space: SpaceId, creator: PrincipalId) -> Result<Vec<GivenSecret>> {
    let mut current = Vec::new();
    for mut given in given_by(ctx, space, creator)?.into_values() {
        if let Some(newest) = given.last().map(|newest| newest.gift)
            && end(ctx, &newest, &given)?.is_none()
        {
            current.extend(given.pop());
        }
    }
    Ok(current)
}

impl Endpoint {
    /// The §8.4 trigger for a secret in the main thread. Check the same constraints as
    /// sending it, so an incompatible policy can be refused before creation.
    pub async fn secret_burn(
        &self,
        space: SpaceId,
        expires: Timestamp,
    ) -> Result<rtk_proto::HeaderBurnClass> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let burn = policy_burn(expires);
            crate::space_management::check_send(&record, &burn)?;
            let envelope = crate::outbox::send_envelope(ctx.tx, &record, record.main_thread, None)?;
            rtk_retention::policy::check_send(&envelope, &burn, ctx.now)?;
            Ok(burn)
        })
        .await
    }

    /// Whether this was the maker's own message rather than a delivery.
    pub async fn original_secret_message(&self, message: MessageRef) -> Result<bool> {
        self.run(move |ctx| Ok(gift_in(ctx, message)?.is_some()))
            .await
    }

    /// Whether this device lately read the log of `space` to where the broker said it ended (§3.9,
    /// §8.5). Until it has, what it does not find there may only not have arrived yet.
    pub async fn has_read_lately(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| read_lately(ctx, &crate::space::load(ctx.tx, space)?))
            .await
    }

    /// Whether the secret `gift` names still stands, by everything this device knows.
    pub async fn secret_standing(&self, gift: SecretGift) -> Result<SecretStanding> {
        self.run(move |ctx| standing(ctx, &gift)).await
    }

    /// Check the relaying device's continuous membership since it signed the transfer.
    pub async fn secret_relayer_stayed(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        device: DeviceId,
        after: Seq,
    ) -> Result<bool> {
        self.run(move |ctx| stayed(ctx, space, (principal, device), after))
            .await
    }

    /// Whether this device has been in `space` without a break since it had read the log up to
    /// `after`. A handle lives for one such stay: holders end what was given before a return.
    pub async fn secret_maker_stayed(&self, space: SpaceId, after: Seq) -> Result<bool> {
        self.run(move |ctx| stayed(ctx, space, (ctx.principal()?, ctx.inner.device), after))
            .await
    }

    /// This principal ends the secret `handle` it made in `space`, or only its generations up to
    /// `through`: from now on it does not stand on this device, and a message that would give it and
    /// still waits is not sent. Everybody else learns it from the journal
    /// ([`crate::BrokerClient::revoke_secret`]) and from this device's word in the space, which is on
    /// its way when this returns.
    pub async fn withdraw_secret(
        &self,
        space: SpaceId,
        handle: SecretHandleId,
        through: Option<Generation>,
    ) -> Result<()> {
        self.run_changed(move |ctx| withdraw(ctx, space, handle, through))
            .await
    }

    /// The newest gift of `handle` that this device read.
    pub async fn secret_given(&self, handle: SecretHandleId) -> Result<Option<GivenSecret>> {
        self.run(move |ctx| {
            let all: Vec<(Vec<u8>, GivenSecret)> = ctx.tx.scan(GIVEN, handle.as_bytes())?;
            Ok(all
                .into_iter()
                .map(|(_, given)| given)
                .max_by_key(|given| (given.gift.generation, given.message.seq)))
        })
        .await
    }

    /// This principal's own secret whose newest generation `message` gave: burning that message
    /// ends the secret (§7.11).
    pub async fn secret_ended_by_burning(&self, message: MessageRef) -> Result<Option<SecretGift>> {
        self.run(move |ctx| {
            let Some(given) = gift_in(ctx, message)? else {
                return Ok(None);
            };
            let newest = gifts(ctx, given.gift.space, given.gift.handle)?
                .last()
                .is_some_and(|newest| newest.gift.generation == given.gift.generation);
            Ok((newest && given.gift.creator == ctx.principal()?).then_some(given.gift))
        })
        .await
    }

    /// What `creator` gave in `space` to any device but the one that made it, and that is not over.
    pub async fn secrets_given(
        &self,
        space: SpaceId,
        creator: PrincipalId,
    ) -> Result<Vec<SecretGift>> {
        self.run(move |ctx| {
            Ok(current(ctx, space, creator)?
                .into_iter()
                .filter(|given| {
                    given.onward || given.recipients.iter().any(|to| *to != given.gift.device)
                })
                .map(|given| given.gift)
                .collect())
        })
        .await
    }

    /// What `device` of this principal made and gave to any other device, and that is not over: what a
    /// broker that hides the removal of `device` can keep in use.
    pub async fn secrets_made_on(&self, device: DeviceId) -> Result<Vec<SecretGift>> {
        self.run(move |ctx| {
            let me = ctx.principal()?;
            let mut made = Vec::new();
            for space in spaces_given_in(ctx, me)? {
                for given in current(ctx, space, me)? {
                    if given.gift.device == device
                        && given.recipients.iter().any(|to| *to != device)
                    {
                        made.push(given.gift);
                    }
                }
            }
            Ok(made)
        })
        .await
    }

    /// How many secrets of `creator`'s went to somebody else in `space` and are not over, and those
    /// of `ending` that did: what ends for everybody when its creator is no longer there, or `device`
    /// of the creator's, where it names one.
    pub async fn shared_secrets(
        &self,
        space: SpaceId,
        creator: PrincipalId,
        device: Option<DeviceId>,
        ending: BTreeSet<SecretHandleId>,
    ) -> Result<u32> {
        self.run(move |ctx| {
            let mut given = current(ctx, space, creator)?;
            given.retain(|given| device.is_none_or(|device| given.gift.device == device));
            for handle in ending {
                if given.iter().all(|given| given.gift.handle != handle) {
                    given.extend(gifts(ctx, space, handle)?.pop());
                }
            }
            let mut shared = 0;
            for given in given {
                let mut to_others = false;
                for device in given.recipients {
                    to_others |= crate::space::holders(ctx, space, device)?
                        .iter()
                        .any(|recipient| *recipient != creator);
                }
                shared += u32::from(to_others);
            }
            Ok(shared)
        })
        .await
    }

    /// The gate facts of one use of the secret `gift` names, read in one transaction with its
    /// standing. The custodian still verifies the request and enforces the creator's policy.
    pub async fn secret_use_state(&self, gift: SecretGift) -> Result<crate::SecretGateState> {
        self.run(move |ctx| {
            let local = crate::secret_proof::local_space(ctx, &gift)?;
            // Everything is judged by the time it is at least, also where the clock was set back.
            ctx.now = time(ctx, local)?;
            let as_of = require(ctx, &gift)?;
            let mut state = crate::secret_gate::gate_state(ctx, local, "secret:use")?;
            state.revocation_as_of = as_of;
            Ok(state)
        })
        .await
    }

    /// Refuse unless the secret `gift` names stands: `secret-use-denied` once it is over,
    /// `policy-input-stale` while that cannot be told.
    pub async fn require_secret_standing(&self, gift: SecretGift) -> Result<()> {
        self.run(move |ctx| require(ctx, &gift).map(drop)).await
    }
}

impl crate::BrokerClient {
    /// Have the authority journal of `space`, where this principal created the secret `handle`,
    /// carry its end (§7.11 "Revoke", §3.9), or only that of its generations up to `through`, and
    /// return the answer. Every device reads that in its feed and counts it from the creator
    /// alone. No right is needed: whoever created a secret takes it back, also after losing
    /// `secret:create`, and from any device. Every error leaves it unsettled; asking again is
    /// harmless.
    pub async fn revoke_secret(
        &self,
        space: SpaceId,
        handle: SecretHandleId,
        through: Option<Generation>,
    ) -> Result<SecretRevocationAck> {
        use rtk_proto::RevocationTarget;
        let target = match through {
            None => RevocationTarget::Secret { space, handle },
            Some(through) => RevocationTarget::SecretThrough {
                space,
                handle,
                through,
            },
        };
        let request = self
            .endpoint
            .run(move |ctx| {
                Ok(rtk_broker::wire::RevokeSubmit {
                    id: rtk_proto::RevocationId::from_bytes(ctx.random()),
                    target,
                    compromised_since: None,
                    requested_at: ctx.now,
                })
            })
            .await?;
        let ack: SecretRevocationAck = self
            .request(&request, std::time::Duration::from_secs(30))
            .await?;
        match ack {
            SecretRevocationAck::Committed { position: 0 } => {
                return Err(SdkError::Outcome(Outcome::Malformed));
            }
            SecretRevocationAck::Committed { .. } => {
                self.endpoint
                    .run_changed(move |ctx| withdraw(ctx, space, handle, through))
                    .await?;
            }
            SecretRevocationAck::NoneOfYours => {}
        }
        Ok(ack)
    }
}
