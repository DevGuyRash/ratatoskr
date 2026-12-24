//! Which broker sequences a space (PRD §18.1, §18.2): the endpoint's own, or a partner's.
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

use crate::endpoint::{Ctx, TrustAnchors};
use crate::store::Tx;
use crate::{Result, SdkError};

/// The partner that sequences a space, by space. Absent where the home broker does.
const ELSEWHERE: &str = "space-sequencer";

/// A partner's broker, as the installed list named it when this endpoint joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Partner {
    pub org: OrgId,
    pub key: VerifyingKey,
}

/// The partner whose broker sequences `space`; `None` for the home broker.
pub(crate) fn partner(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Partner>> {
    tx.get(ELSEWHERE, space.as_bytes())
}

/// The key `space`'s sequencer signs with.
pub(crate) fn key_in(tx: &Tx<'_>, trust: &TrustAnchors, space: SpaceId) -> Result<VerifyingKey> {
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

/// An annotation, once the sequencer of the space it names has signed it.
pub(crate) fn verify_item<'a>(
    ctx: &Ctx<'_>,
    annotation: &'a SignedAnnotation,
) -> Result<&'a DeliveryAnnotation> {
    Ok(annotation.verify(&key(ctx, annotation.statement.space)?)?)
}

/// Whether this endpoint still takes and sends anything in `space`: its own broker sequences it, or
/// one the installed list names with the key the space was joined under.
pub(crate) fn followed(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    let Some(partner) = partner(tx, space)? else {
        return Ok(true);
    };
    Ok(crate::partner::find(tx, partner.org)?
        .is_some_and(|listed| listed.broker.broker == partner.key))
}

/// The partner that `named`, the sequencer an invitation names, belongs to; `None` for the home
/// broker. `not-admitted` for a broker that the installed list does not name.
pub(crate) fn named(ctx: &Ctx<'_>, named: Option<BrokerId>) -> Result<Option<Partner>> {
    let Some(named) = named.filter(|id| *id != BrokerId::from_key(&ctx.inner.trust.broker)) else {
        return Ok(None);
    };
    for org in crate::partner::orgs(ctx.tx)? {
        if let Some(listed) = crate::partner::find(ctx.tx, org)?
            && BrokerId::from_key(&listed.broker.broker) == named
        {
            return Ok(Some(Partner {
                org,
                key: listed.broker.broker,
            }));
        }
    }
    Err(SdkError::Outcome(Outcome::NotAdmitted))
}

/// This endpoint joins `space`, which `partner` sequences.
pub(crate) fn joined(ctx: &Ctx<'_>, space: SpaceId, partner: Option<Partner>) -> Result<()> {
    match partner {
        Some(partner) => ctx.tx.put(ELSEWHERE, space.as_bytes(), &partner),
        None => ctx.tx.delete(ELSEWHERE, space.as_bytes()),
    }
}
