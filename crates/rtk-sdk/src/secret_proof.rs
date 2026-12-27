//! §7.11, §3.9. An S1 carrier copies one maker-signed statement, never
//! the source roster, a feed page or the maker's list of other handles.
use crate::endpoint::Ctx;
use crate::secret_standing::{self, GivenSecret, SecretEnd, SecretGift, SecretStanding};
use crate::{Compose, OutboxId, Result, SdkError};
use rtk_proto::{Audience, ControlPayload, Payload, SecretPayload, Signed};
use rtk_types::{DeviceId, MessageRef, Outcome, PrincipalId, SpaceId, Timestamp, defaults};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk.secret.standing/1";
const SOURCE: &str = "secret-proof-source";
const ROOT: &str = "secret-proof-root";
const LAST: &str = "secret-proof-last";
const ROUTE: &str = "secret-proof-route";
const CANDIDATE: &str = "secret-proof-candidate";
const MAKER: &str = "secret-proof-maker";
const PENDING: &str = "secret-proof-unchecked";
const HERE: &str = "secret-proof-here";

pub(crate) use rtk_proto::SecretProof as Proof;
#[derive(Serialize, Deserialize)]
struct Route {
    subject: [u8; 32],
    space: SpaceId,
    recipients: BTreeSet<PrincipalId>,
    last: Option<OutboxId>,
    sent: Option<[u8; 32]>,
}

fn subject(payload: &SecretPayload) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.secret.carried",
        payload,
    )?)
}
pub(crate) fn project(mut payload: SecretPayload) -> Result<SecretPayload> {
    let signed = payload.authority.as_mut().ok_or(Outcome::PolicyDenied)?;
    signed.signature = signed
        .statement
        .forward_signature
        .ok_or(Outcome::UnsupportedForRecipient)?;
    signed.statement = signed.statement.for_delivery()?;
    Ok(payload)
}

/// Only a party in the creating space knows the return route.
pub(crate) fn source(ctx: &Ctx<'_>, gift: SecretGift) -> Result<SecretGift> {
    Ok(ctx
        .tx
        .get(SOURCE, &rtk_codec::to_vec(&gift)?)?
        .unwrap_or(gift))
}

pub(crate) fn root(ctx: &Ctx<'_>, message: MessageRef, payload: &SecretPayload) -> Result<()> {
    let Some(signed) = payload
        .authority
        .as_ref()
        .filter(|a| a.statement.forward_signature.is_some())
    else {
        return Ok(());
    };
    let gift = SecretGift::new(&signed.statement, payload.handle.expiry())?;
    let projected = project(payload.clone())?;
    ctx.tx
        .put(SOURCE, &rtk_codec::to_vec(&gift.for_delivery()?)?, &gift)?;
    ctx.tx.put(
        ROOT,
        &crate::store::seq_key(message.space, message.seq),
        &(subject(&projected)?, Proof::binding(&payload.policy)?),
    )
}
pub(crate) fn portable(ctx: &Ctx<'_>, message: Option<MessageRef>) -> Result<bool> {
    match message {
        Some(m) => Ok(original(ctx, m)?.is_some()),
        None => Ok(false),
    }
}
type Subject = ([u8; 32], [u8; 32]);
fn original(ctx: &Ctx<'_>, message: MessageRef) -> Result<Option<Subject>> {
    ctx.tx
        .get(ROOT, &crate::store::seq_key(message.space, message.seq))
}

/// Derive the end from precisely the records that govern the maker's own copy.
pub(crate) fn make(ctx: &mut Ctx<'_>, space: SpaceId, live: bool) -> Result<Vec<Signed<Proof>>> {
    let mut proofs = Vec::new();
    let mut carriers = None;
    let read = secret_standing::read_at(ctx, space)?;
    for gifts in secret_standing::given_by(ctx, space, ctx.principal()?)?.into_values() {
        for row in gifts.iter().filter(|row| {
            row.onward && row.gift.device == ctx.inner.device && row.gift.expires > ctx.now
        }) {
            let gift = row.gift;
            let Some((subject, binding)) = original(ctx, row.message)? else {
                continue;
            };
            let mut end = secret_standing::end(ctx, &gift, &gifts)?;
            if end.is_none() && !secret_standing::stayed(ctx, space, gift.device, gift.after)? {
                end = Some(SecretEnd::CreatorAway);
            }
            let as_of = if end.is_some() {
                ctx.clock
            } else {
                let Some(at) = read.filter(|_| live) else {
                    continue;
                };
                let gate = crate::secret_gate::gate_state(ctx, space, "secret:create");
                if !gate.is_ok_and(|state| state.require().is_ok()) {
                    continue;
                }
                at.min(ctx.clock)
            };
            // Only the source knows who can still share. Send each
            // carrier its own word so none needs to export that roster.
            if carriers.is_none() {
                let record = crate::space::load(ctx.tx, space)?;
                carriers = Some(
                    crate::space::roster(ctx, space)?
                        .into_iter()
                        .filter(|d| record.policy.holds_at(d.principal, "secret:share", ctx.now))
                        .map(|d| d.device)
                        .collect::<Vec<_>>(),
                );
            }
            for &via in carriers.iter().flatten() {
                if !secret_standing::stayed(ctx, space, via, gift.after)? {
                    continue;
                }
                let proof = Signed::sign(
                    Proof {
                        via,
                        gift: gift.for_delivery()?,
                        subject,
                        binding,
                        as_of,
                        end,
                    },
                    ctx.inner.keys().signing(),
                )?;
                if via == ctx.inner.device {
                    remember(ctx, &proof, ctx.clock)?;
                }
                proofs.push(proof);
            }
        }
    }
    Ok(proofs)
}

fn remember(ctx: &Ctx<'_>, proof: &Signed<Proof>, delivered: Timestamp) -> Result<()> {
    let p = &proof.statement;
    if p.end.is_none() && p.as_of > delivered.saturating_add(crate::governance::CLOCK_SKEW) {
        return Ok(());
    }
    if let Some(old) = ctx.tx.get::<Signed<Proof>>(LAST, &p.subject)? {
        let prior = old.statement;
        // A terminal observation cannot be undone by a later live statement.
        if prior.end.is_some() && p.end.is_none()
            || prior.end.is_some() == p.end.is_some() && prior.as_of > p.as_of
        {
            return Ok(());
        }
    }
    ctx.tx.put(LAST, &p.subject, proof)
}

/// Only the making device's own word installs an exportable statement here.
pub(crate) fn heard(
    ctx: &Ctx<'_>,
    row: &GivenSecret,
    proof: &Signed<Proof>,
    at: Timestamp,
) -> Result<()> {
    let p = &proof.statement;
    if p.via == ctx.inner.device
        && p.gift == row.gift.for_delivery()?
        && original(ctx, row.message)? == Some((p.subject, p.binding))
    {
        remember(ctx, proof, at)?;
    }
    Ok(())
}

fn send(ctx: &mut Ctx<'_>, key: &[u8], mut route: Route) -> Result<Option<OutboxId>> {
    let Some(proof) = ctx.tx.get::<Signed<Proof>>(LAST, &route.subject)? else {
        return Err(Outcome::PolicyInputStale.into());
    };
    let p = &proof.statement;
    let digest = rtk_proto::tagged_digest("ratatoskr.secret.proof-sent", &proof)?;
    if route.sent == Some(digest)
        && let Some(last) = route.last
        && !crate::outbox::load(ctx.tx, last)?
            .is_some_and(|e| matches!(e.state, crate::outbox::EntryState::Failed(_)))
    {
        return Ok(None);
    }
    if p.end.is_none() {
        let original = source(ctx, p.gift)?;
        crate::secret_gate::gate_state(ctx, original.space, "secret:share")?.require()?;
        secret_standing::require(ctx, &original)?;
    }
    let target = crate::space::load(ctx.tx, route.space)?;
    let mut compose = Compose::new(
        route.space,
        target.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(&proof)?,
        }),
    );
    compose.audience = Audience::Principals(route.recipients.clone());
    let id = crate::outbox::queue(ctx, compose)?;
    route.sent = Some(digest);
    route.last = Some(id);
    ctx.tx.put(ROUTE, key, &route)?;
    Ok(Some(id))
}

/// Queued in the same transaction as the unchanged secret, after it in space order.
pub(crate) fn carry(
    ctx: &mut Ctx<'_>,
    payload: &SecretPayload,
    space: SpaceId,
    recipients: BTreeSet<PrincipalId>,
) -> Result<()> {
    let subject = subject(payload)?;
    let proof = ctx
        .tx
        .get::<Signed<Proof>>(LAST, &subject)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    if proof.statement.end.is_some()
        || !proof
            .statement
            .as_of
            .is_fresh(ctx.now, defaults::REVOCATION_FEED_FRESHNESS)
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let key = rtk_codec::to_vec(&(subject, space))?;
    send(
        ctx,
        &key,
        Route {
            subject,
            space,
            recipients,
            last: None,
            sent: None,
        },
    )?;
    Ok(())
}

pub(crate) fn renew(ctx: &mut Ctx<'_>) -> Result<Vec<OutboxId>> {
    let mut sent = Vec::new();
    for (key, route) in ctx.tx.scan::<Route>(ROUTE, &[])? {
        if ctx
            .tx
            .get::<Signed<Proof>>(LAST, &route.subject)?
            .is_none_or(|p| p.statement.gift.expires <= ctx.now)
        {
            ctx.tx.delete(ROUTE, &key)?;
            continue;
        }
        if let Ok(id) = crate::receive::verdict(send(ctx, &key, route))? {
            sent.extend(id);
        }
    }
    Ok(sent)
}

#[derive(Serialize, Deserialize)]
struct Delivery {
    via: DeviceId,
    message: MessageRef,
    subject: [u8; 32],
}

pub(crate) fn arrived(
    ctx: &Ctx<'_>,
    gift: SecretGift,
    message: MessageRef,
    via: DeviceId,
    payload: &SecretPayload,
) -> Result<()> {
    let digest = subject(payload)?;
    let key = rtk_codec::to_vec(&(digest, message.space, via))?;
    if !ctx.tx.exists(CANDIDATE, &key)? {
        ctx.tx.put(CANDIDATE, &key, &(message, gift))?;
    }
    Ok(())
}

/// Until the original maker has vouched for the precise carried payload,
/// no unverified copy selects a local space or takes the place of another.
pub(crate) fn check_delivery(ctx: &Ctx<'_>, given: &GivenSecret) -> Result<()> {
    let Some(local) = delivery(ctx, &given.gift)? else {
        if secret_standing::given_by(ctx, given.gift.space, given.gift.creator)?
            .get(&given.gift.handle)
            .is_some_and(|roots| roots.iter().any(|root| root.gift == given.gift))
        {
            return Ok(());
        }
        return Err(Outcome::PolicyInputStale.into());
    };
    let m = given.message;
    let held = crate::receive::message(ctx.tx, m.space, m.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let Payload::Secret(payload) = crate::receive::held_body(ctx.tx, &held)?.payload else {
        return Err(Outcome::NotVisible.into());
    };
    if held.header.statement.sender_device != local.via
        || m.space != local.message.space
        || subject(&payload)? != local.subject
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    Ok(())
}

pub(crate) fn verified_maker(
    ctx: &Ctx<'_>,
    maker: rtk_types::DeviceId,
    key: rtk_crypto::VerifyingKey,
) -> Result<()> {
    ctx.tx.put(MAKER, maker.as_bytes(), &key)?;
    for (index, (space, at, proof)) in ctx
        .tx
        .scan::<(SpaceId, Timestamp, Signed<Proof>)>(PENDING, maker.as_bytes())?
    {
        ctx.tx.delete(PENDING, &index)?;
        apply(ctx, space, at, proof)?;
    }
    Ok(())
}
fn delivery(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<Option<Delivery>> {
    ctx.tx.get(HERE, &rtk_codec::to_vec(gift)?)
}
pub(crate) fn local_space(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<SpaceId> {
    Ok(delivery(ctx, gift)?.map_or(gift.space, |d| d.message.space))
}

pub(crate) fn receive(
    ctx: &Ctx<'_>,
    space: SpaceId,
    via: DeviceId,
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let Ok(proof) = rtk_codec::from_slice::<Signed<Proof>>(bytes) else {
        return Ok(());
    };
    if proof.statement.via != via {
        return Ok(());
    }
    apply(ctx, space, at, proof)
}
pub(crate) fn maker_key(
    ctx: &Ctx<'_>,
    gift: &SecretGift,
) -> Result<Option<rtk_crypto::VerifyingKey>> {
    if crate::facts::load(ctx.tx, gift.creator)?.is_some() {
        Ok(
            crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, gift.creator, gift.device)
                .ok(),
        )
    } else {
        ctx.tx.get(MAKER, gift.device.as_bytes())
    }
}
fn apply(ctx: &Ctx<'_>, space: SpaceId, at: Timestamp, proof: Signed<Proof>) -> Result<()> {
    let p = &proof.statement;
    let gift = p.gift;
    let Some((message, candidate)) = ctx.tx.get::<(MessageRef, SecretGift)>(
        CANDIDATE,
        &rtk_codec::to_vec(&(p.subject, space, p.via))?,
    )?
    else {
        return Ok(());
    };
    if candidate != gift || message.space != space {
        return Ok(());
    }
    let Some(key) = maker_key(ctx, &gift)? else {
        let index = [gift.device.as_bytes().as_slice(), p.subject.as_slice()].concat();
        return ctx.tx.put(PENDING, &index, &(space, at, proof));
    };
    if delivery(ctx, &gift)?
        .is_some_and(|d| d.via != p.via || d.message.space != space || d.subject != p.subject)
    {
        return Ok(());
    }
    if proof.verify(&key).is_ok() {
        remember(ctx, &proof, at)?;
        let index = rtk_codec::to_vec(&gift)?;
        if !ctx.tx.exists(HERE, &index)? {
            ctx.tx.put(
                HERE,
                &index,
                &Delivery {
                    via: p.via,
                    message,
                    subject: p.subject,
                },
            )?;
        }
    }
    Ok(())
}

pub(crate) fn standing(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<Option<SecretStanding>> {
    let Some(local) = delivery(ctx, gift)? else {
        return Ok(None);
    };
    let space = local.message.space;
    let proof = ctx.tx.get::<Signed<Proof>>(LAST, &local.subject)?;
    if let Some(end) = proof.as_ref().and_then(|p| p.statement.end) {
        return Ok(Some(SecretStanding::Ended(end)));
    }
    if ctx.now >= gift.expires {
        return Ok(Some(SecretStanding::Ended(SecretEnd::Expired)));
    }
    if !secret_standing::stayed(ctx, space, ctx.inner.device, local.message.seq)?
        || !secret_standing::stayed(ctx, space, local.via, local.message.seq)?
    {
        return Ok(Some(SecretStanding::Ended(SecretEnd::Outside)));
    }
    if let Some(given) = secret_standing::delivery_in(ctx, local.message)?
        && secret_standing::burned(ctx, &given, gift)?
    {
        return Ok(Some(SecretStanding::Ended(SecretEnd::Burned)));
    }
    if let Some(proof) = proof
        && let Some(at) = secret_standing::read_at(ctx, space)?
    {
        let as_of = at.min(proof.statement.as_of);
        if proof.statement.gift == *gift
            && as_of.is_fresh(ctx.now, defaults::REVOCATION_FEED_FRESHNESS)
        {
            return Ok(Some(SecretStanding::Stands { as_of }));
        }
    }
    Ok(Some(SecretStanding::Unknown))
}

impl crate::Endpoint {
    /// Authority, journal and passport scope at the receiving endpoint.
    pub async fn secret_local_space(&self, gift: SecretGift) -> Result<SpaceId> {
        self.run(move |ctx| local_space(ctx, &gift)).await
    }

    /// The exact maker signature for the delivery this endpoint verified.
    pub async fn carried_proof(&self, gift: SecretGift) -> Result<Signed<Proof>> {
        self.run(move |ctx| {
            let local = delivery(ctx, &gift)?.ok_or(Outcome::PolicyInputStale)?;
            ctx.tx
                .get::<Signed<Proof>>(LAST, &local.subject)?
                .filter(|p| p.statement.gift == gift && p.statement.subject == local.subject)
                .ok_or_else(|| Outcome::PolicyInputStale.into())
        })
        .await
    }
}
