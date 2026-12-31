//! Which broker sequences a space (PRD §18.1, §18.2, §18.4). A space
//! can move from the endpoint's own broker to an appointed successor. The
//! appointment sets the first position of its new signing key.
//!
//! An endpoint pins its home broker. It joins a space that another broker sequences only when the
//! invitation, which the inviting device signed, names a broker that the installed list of partner
//! orgs names too ([`crate::partner`]). The key is taken from that list. What the home broker says of
//! its peers is that broker's word alone, and is not asked.
//!
//! The key stays with the space from then on, so what was sequenced stays readable whatever
//! becomes of the partnership. Whether the space is still followed is another question
//! ([`followed`]): a partner that is no longer listed, or that the list names with another key,
//! sequences nothing more for this endpoint.
//!
//! Everything this crate checks that a space's sequencer signed goes through this module. The home
//! broker relays the requests for such a space and the answers to them, and cannot sign in the
//! sequencer's place.

use rtk_crypto::VerifyingKey;
use rtk_proto::{BrokerId, DeliveryAnnotation, SignedAnnotation};
use rtk_types::{OrgId, Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use crate::endpoint::{Ctx, TrustAnchors};
use crate::store::Tx;
use crate::{Result, SdkError};

/// The partner that sequences a space, by space. Absent where the home broker does.
pub(crate) const ELSEWHERE: &str = "space-sequencer";

/// A partner's broker, as the installed list named it when this endpoint joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Partner {
    pub org: OrgId,
    pub key: VerifyingKey,
}

/// The partner whose broker sequences `space`; `None` for the home broker.
pub(crate) fn partner(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Partner>> {
    let partner: Option<Partner> = tx.get(ELSEWHERE, space.as_bytes())?;
    partner
        .map(|partner| {
            Ok(Partner {
                key: crate::server_keys::newest(tx, partner.key)?,
                ..partner
            })
        })
        .transpose()
}

/// The key `space`'s sequencer signs with.
pub(crate) fn key_in(tx: &Tx<'_>, trust: &TrustAnchors, space: SpaceId) -> Result<VerifyingKey> {
    if let Some(key) = crate::succession::current(tx, space)? {
        return Ok(key);
    }
    Ok(partner(tx, space)?.map_or(trust.broker, |partner| partner.key))
}

/// [`key_in`], for a running transaction.
pub(crate) fn key(ctx: &Ctx<'_>, space: SpaceId) -> Result<VerifyingKey> {
    key_in(ctx.tx, &ctx.inner.trust, space)
}

/// The broker that sequences `space`.
pub(crate) fn id(ctx: &Ctx<'_>, space: SpaceId) -> Result<BrokerId> {
    Ok(BrokerId::from_key(&key(ctx, space)?))
}

/// The key that `annotation` counts under: that of the server that sequenced the position, as it
/// is now, or one it replaced that had vouched for exactly this ([`crate::server_keys`]).
/// Historical items remain attributable after multiple changes of sequencer.
pub(crate) fn key_of(ctx: &Ctx<'_>, annotation: &SignedAnnotation) -> Result<VerifyingKey> {
    let of = &annotation.statement;
    crate::server_keys::of_annotation(ctx, sequenced_by(ctx, of.space, of.seq)?, annotation)
}

/// The key that `signed`, which this endpoint had checked and kept, was signed with.
pub(crate) fn kept_key<T: rtk_proto::Statement>(
    ctx: &Ctx<'_>,
    space: SpaceId,
    signed: &rtk_proto::Signed<T>,
) -> Result<VerifyingKey> {
    crate::server_keys::of_kept(ctx.tx, key(ctx, space)?, signed)
}

/// A key of the server that sequenced position `seq`.
fn sequenced_by(ctx: &Ctx<'_>, space: SpaceId, seq: rtk_types::Seq) -> Result<VerifyingKey> {
    let moves = crate::succession::moves(ctx.tx, space)?;
    let current = match moves.last() {
        Some(m) => m.successor,
        None => crate::succession::current(ctx.tx, space)?
            .unwrap_or(partner(ctx.tx, space)?.map_or(ctx.inner.trust.broker, |p| p.key)),
    };
    Ok(rtk_retention::integrity::annotation_key(
        seq,
        current,
        intervals(&moves),
    ))
}

/// Each interval ends at the appointment verified by this endpoint.
pub(crate) fn intervals(
    moves: &[crate::succession::Move],
) -> impl Iterator<Item = (rtk_types::Seq, VerifyingKey)> {
    moves
        .iter()
        .map(|m| (m.installed.statement.0.anchor.seq, m.previous))
}

/// An annotation, once the sequencer of the space it names has signed it.
pub(crate) fn verify_item<'a>(
    ctx: &Ctx<'_>,
    annotation: &'a SignedAnnotation,
) -> Result<&'a DeliveryAnnotation> {
    Ok(annotation.verify(&key_of(ctx, annotation)?)?)
}

/// Whether this endpoint takes and sends anything in `space` now: its own broker sequences it, or
/// one that the installed list names with the key the space was joined under, and that this
/// process has compared its state with ([`compared`]).
pub(crate) fn followed(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(held(ctx, space)?.is_none())
}

/// What keeps `space` waiting, if it is not [`followed`]: `not-admitted` where the partner is
/// trusted no longer, `target-unavailable` until its broker has answered.
pub(crate) fn held(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Outcome>> {
    let Some(partner) = partner(ctx.tx, space)? else {
        return Ok(None);
    };
    Ok(if !listed(ctx.tx, &partner)? {
        Some(Outcome::NotAdmitted)
    } else if !is_compared(ctx, &partner) {
        Some(Outcome::TargetUnavailable)
    } else {
        None
    })
}

/// Whether the installed list names `partner` with the key it has here.
pub(crate) fn listed(tx: &Tx<'_>, partner: &Partner) -> Result<bool> {
    let Some(listed) = crate::partner::find(tx, partner.org)? else {
        return Ok(false);
    };
    Ok(crate::server_keys::newest(tx, listed.broker.broker)? == partner.key)
}

/// The spaces that wait for a partner's broker ([`followed`]).
pub(crate) fn waiting(ctx: &Ctx<'_>) -> Result<BTreeSet<SpaceId>> {
    let mut spaces = BTreeSet::new();
    for record in elsewhere(ctx)? {
        if !followed(ctx, record.space)? {
            spaces.insert(record.space);
        }
    }
    Ok(spaces)
}

/// Every space that a partner sequences, whatever became of it here.
pub(crate) fn all_elsewhere(ctx: &mut Ctx<'_>) -> Result<BTreeSet<SpaceId>> {
    let spaces = elsewhere(ctx)?;
    Ok(spaces.into_iter().map(|record| record.space).collect())
}

/// The spaces of this endpoint that a partner sequences.
fn elsewhere(ctx: &Ctx<'_>) -> Result<Vec<crate::space::SpaceRecord>> {
    if ctx.tx.scan::<Partner>(ELSEWHERE, &[])?.is_empty() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for record in crate::space::all(ctx.tx)? {
        if partner(ctx.tx, record.space)?.is_some() {
            records.push(record);
        }
    }
    Ok(records)
}

/// The listed partners whose brokers sequence a space this endpoint still reads.
pub(crate) fn partners(ctx: &Ctx<'_>) -> Result<Vec<Partner>> {
    let mut partners: Vec<Partner> = Vec::new();
    for record in elsewhere(ctx)? {
        if let Some(partner) = partner(ctx.tx, record.space)?
            && crate::rejoin::reads_feeds(ctx, &record)?
            && !partners.contains(&partner)
            && listed(ctx.tx, &partner)?
        {
            partners.push(partner);
        }
    }
    Ok(partners)
}

/// The spaces that `of` sequences and this endpoint is still in, for one round of what is asked
/// about each: from the one after the last that a round got to ([`reached`]).
pub(crate) fn round(ctx: &Ctx<'_>, of: &Partner) -> Result<Vec<SpaceId>> {
    let mut spaces = Vec::new();
    for record in elsewhere(ctx)? {
        if partner(ctx.tx, record.space)?.as_ref() == Some(of)
            && record.state != crate::SpaceState::Removed
        {
            spaces.push(record.space);
        }
    }
    spaces.sort_unstable();
    let mut reached = lock(&ctx.inner.partners_reached);
    let id = BrokerId::from_key(&of.key);
    if let Some(last) = reached.get(&id) {
        spaces.retain(|space| space > last);
        if spaces.is_empty() {
            // The remaining spaces left the round while the partner was away.
            reached.remove(&id);
        }
    }
    Ok(spaces)
}

/// A round got to `space` and has more to ask, or it is through.
pub(crate) fn reached(ctx: &Ctx<'_>, partner: &Partner, space: Option<SpaceId>) {
    let mut reached = lock(&ctx.inner.partners_reached);
    let id = BrokerId::from_key(&partner.key);
    match space {
        Some(space) => reached.insert(id, space),
        None => reached.remove(&id),
    };
}

/// Whether the last round with `partner` ended before it was through.
pub(crate) fn is_open(ctx: &Ctx<'_>, partner: &Partner) -> bool {
    lock(&ctx.inner.partners_reached).contains_key(&BrokerId::from_key(&partner.key))
}

fn lock<T>(of: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    of.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// This process has compared its state with `partner`'s record of this device, or began with that
/// partner itself. A reopened database may be an older copy, which a broker that saw the newer
/// state can tell (§4.6); until each has been asked, the spaces it sequences wait. The others go on.
pub(crate) fn compared(ctx: &Ctx<'_>, partner: &Partner) {
    ctx.inner
        .partners_compared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(BrokerId::from_key(&partner.key));
}

pub(crate) fn is_compared(ctx: &Ctx<'_>, partner: &Partner) -> bool {
    ctx.inner
        .partners_compared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&BrokerId::from_key(&partner.key))
}

/// The partner that `named`, the sequencer an invitation names, belongs to; `None` for the home
/// broker. `not-admitted` for a broker that the installed list does not name.
pub(crate) fn named(ctx: &Ctx<'_>, named: Option<BrokerId>) -> Result<Option<Partner>> {
    let home = ctx.inner.trust.broker;
    let former = crate::server_keys::led_to(ctx.tx, home)?;
    let Some(named) = named.filter(|id| {
        *id != BrokerId::from_key(&home)
            && !former
                .iter()
                .any(|change| BrokerId::from_key(&change.previous) == *id)
    }) else {
        return Ok(None);
    };
    for org in crate::partner::orgs(ctx.tx)? {
        if let Some(listed) = crate::partner::find(ctx.tx, org)? {
            let key = crate::server_keys::newest(ctx.tx, listed.broker.broker)?;
            let former = crate::server_keys::led_to(ctx.tx, key)?;
            // An invitation from before a change names the key of its day.
            if BrokerId::from_key(&key) == named
                || former
                    .iter()
                    .any(|change| BrokerId::from_key(&change.previous) == named)
            {
                return Ok(Some(Partner { org, key }));
            }
        }
    }
    Err(SdkError::Outcome(Outcome::NotAdmitted))
}

/// This endpoint joins `space`, which `partner` sequences.
pub(crate) fn joined(ctx: &Ctx<'_>, space: SpaceId, partner: Option<Partner>) -> Result<()> {
    match partner {
        Some(partner) => {
            // The first space with this partner: it has nothing of this device to compare with.
            let mut known = false;
            for (_, held) in ctx.tx.scan::<Partner>(ELSEWHERE, &[])? {
                known |= crate::server_keys::newest(ctx.tx, held.key)? == partner.key;
            }
            if !known {
                compared(ctx, &partner);
            }
            ctx.tx.put(ELSEWHERE, space.as_bytes(), &partner)
        }
        None => ctx.tx.delete(ELSEWHERE, space.as_bytes()),
    }
}

/// `partner`'s broker answered, and refused its feeds or not.
pub(crate) fn set_unfed(ctx: &Ctx<'_>, partner: &Partner, refused: bool) {
    let mut unfed = ctx
        .inner
        .partners_unfed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = BrokerId::from_key(&partner.key);
    if refused {
        unfed.insert(id);
    } else {
        unfed.remove(&id);
    }
}

pub(crate) fn is_unfed(ctx: &Ctx<'_>, partner: &Partner) -> bool {
    ctx.inner
        .partners_unfed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&BrokerId::from_key(&partner.key))
}
