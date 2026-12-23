//! What lets somebody who never met a principal authenticate it (PRD §4.1, §4.3): its credential,
//! device chain and newest key-transparency proof, and the postures of its devices.
//!
//! Nothing in a card is trusted because of who passed it on. The facts replay to an org root the
//! receiver pinned, the devices of a principal it never met have to be in the transparency log it
//! follows, because a first device certifies itself, and a posture carries its org's signature. A
//! card therefore travels wherever two parties meet first: a request to join carries the
//! requester's, an invitation the inviter's, the admission data the newcomer's to all members,
//! and a Welcome the members' to the newcomer.
use crate::endpoint::Ctx;
use crate::facts::{self, PrincipalFacts};
use crate::{MemberPosture, Result};
use rtk_proto::Signed;
use rtk_types::{HasOutcome, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityCard {
    facts: PrincipalFacts,
    postures: Vec<Signed<MemberPosture>>,
}

/// What one handoff of the join exchange takes, with the cards in it. The broker relays it in one
/// frame, of 1 MiB unless its operator chose more. Another transport names its own room.
pub(crate) const HANDOFF: usize = 896 * 1024;
/// The most the newcomer's card takes of its admission data.
const MAX_CANDIDATE: usize = 64 * 1024;
/// What the tree of a group takes in a Welcome, by member.
const TREE: usize = 1024;

impl IdentityCard {
    /// What this endpoint knows of `principal`, as a stranger needs it: its devices as the log
    /// shows them now, without every older lookup that showed them.
    pub(crate) fn of(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<Self>> {
        let Some(mut facts) = facts::load(ctx.tx, principal)? else {
            return Ok(None);
        };
        let newest = facts
            .kt
            .iter()
            .filter(|proof| of_principal(proof))
            .max_by_key(|proof| proof.lookup.head.size)
            .cloned();
        facts.kt = newest.into_iter().collect();
        let mut postures = Vec::new();
        for entry in &facts.chain {
            let device = entry.certificate.statement.device;
            postures.extend(crate::posture::signed(
                ctx.tx,
                &ctx.inner.trust,
                device,
                ctx.now,
            )?);
        }
        Ok(Some(Self { facts, postures }))
    }

    pub(crate) fn principal(&self) -> PrincipalId {
        self.facts.principal()
    }

    /// Check the card and keep what it proves. Its credential is judged at `at`: now, or when the
    /// item that presents it was sequenced, however late this endpoint reads that.
    fn learn_at(self, ctx: &Ctx<'_>, at: Timestamp) -> Result<()> {
        let principal = self.principal();
        let known = facts::load(ctx.tx, principal)?.is_some();
        if !known {
            self.in_log(ctx)?;
        }
        let shown = self.facts.kt.clone();
        match facts::record_at(ctx.tx, &ctx.inner.trust, ctx.now, at, self.facts) {
            // Facts no newer than those held prove nothing more, which is no fault of theirs. Their
            // lookups do: they show the devices as they were when the card was made.
            Err(error) if known && error.outcome() == Outcome::PolicyInputStale => {
                facts::add_lookups(ctx, principal, shown)?;
            }
            result => result?,
        }
        for posture in self.postures {
            // One that does not verify grants no class (§4.8), and refuses nobody.
            if posture.statement.principal == principal
                && let Err(outcome) = crate::receive::verdict(crate::posture::keep(ctx, posture))?
            {
                tracing::debug!(%principal, %outcome, "presented posture not recorded");
            }
        }
        Ok(())
    }

    /// Whether the log shows every active device of the card. `facts::record` checks the proof.
    fn in_log(&self, ctx: &Ctx<'_>) -> Result<()> {
        let set = self
            .facts
            .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
        let shown = set
            .active_devices()
            .filter_map(|device| set.device(device))
            .all(|device| {
                let certificate = device.current_certificate();
                self.facts.kt.iter().any(|proof| {
                    of_principal(proof) && proof.lookup.entry.devices.contains(&certificate)
                })
            });
        if !shown {
            return Err(Outcome::NotAdmitted.into());
        }
        Ok(())
    }

    /// [`learn_at`](Self::learn_at) of somebody the receiver can do without: a card that does not hold
    /// refuses nobody, and whoever needs those facts judges by what it has, or waits.
    pub(crate) fn take(self, ctx: &Ctx<'_>) -> Result<()> {
        self.take_at(ctx, ctx.now)
    }

    /// [`take`](Self::take) a card presented in an item sequenced at `at`.
    pub(crate) fn take_at(self, ctx: &Ctx<'_>, at: Timestamp) -> Result<()> {
        let principal = self.principal();
        if let Err(outcome) = crate::receive::verdict(self.learn_at(ctx, at))? {
            tracing::debug!(%principal, %outcome, "identity card not recorded");
        }
        Ok(())
    }

    /// The card of a newcomer for the members its Add is sent to. One that outgrows the control
    /// stays out of it, and the members judge by what they know of the newcomer.
    pub(crate) fn candidate(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<Self>> {
        let Some(card) = Self::of(ctx, principal)? else {
            return Ok(None);
        };
        let fits = rtk_codec::to_vec(&card)?.len() <= MAX_CANDIDATE;
        Ok(fits.then_some(card))
    }
}

fn of_principal(proof: &facts::KtProof) -> bool {
    matches!(
        proof.lookup.identifier,
        rtk_kt::LookupIdentifier::Principal(_)
    )
}

/// The members of a space, as a newcomer is introduced to them. It needs all of them to join,
/// because it checks the certificate of every member of the group.
pub(crate) struct Introductions {
    pub cards: Vec<IdentityCard>,
    /// Whether nobody was left out for want of room.
    pub complete: bool,
}

/// The cards of `principals` that `room` bytes hold, in that order.
fn cards(
    ctx: &Ctx<'_>,
    principals: impl IntoIterator<Item = PrincipalId>,
    mut room: usize,
) -> Result<Introductions> {
    let mut cards = Vec::new();
    for principal in principals {
        let Some(card) = IdentityCard::of(ctx, principal)? else {
            continue;
        };
        let size = rtk_codec::to_vec(&card)?.len();
        if size > room {
            return Ok(Introductions {
                cards,
                complete: false,
            });
        }
        room -= size;
        cards.push(card);
    }
    Ok(Introductions {
        cards,
        complete: true,
    })
}

/// The members of `space` for the Welcome of `newcomer`, but for those it `met` in this exchange,
/// as far as they fit in `room`.
pub(crate) fn for_welcome(
    ctx: &mut Ctx<'_>,
    space: rtk_types::SpaceId,
    newcomer: PrincipalId,
    met: &BTreeSet<PrincipalId>,
    room: usize,
) -> Result<Introductions> {
    let members: BTreeSet<_> = crate::space::roster(ctx, space)?
        .into_iter()
        .map(|member| member.principal)
        .filter(|member| *member != newcomer && !met.contains(member))
        .collect();
    cards(ctx, members, room)
}

/// What a Welcome of `space` takes besides cards, before there is one.
pub(crate) fn welcome_size(ctx: &mut Ctx<'_>, space: rtk_types::SpaceId) -> Result<usize> {
    let tree = crate::space::roster(ctx, space)?.len().saturating_mul(TREE);
    Ok(crate::newcomer::state_size(ctx, space)?.saturating_add(tree))
}

/// Whom an invitation introduces: whoever signed it or its policy, and, in a space whose Welcome
/// has no room for everybody, as many of the others as fit here. `room` is what the transport
/// carries in each of the two.
pub(crate) fn for_invitation(
    ctx: &mut Ctx<'_>,
    invitation: &crate::Invitation,
    room: usize,
) -> Result<Vec<IdentityCard>> {
    let mut first = vec![invitation.inviter];
    if invitation.policy.creator != invitation.inviter {
        first.push(invitation.policy.creator);
    }
    let met = first.iter().copied().collect();
    let space = invitation.space;
    let left = room.saturating_sub(welcome_size(ctx, space)?);
    let rest = for_welcome(ctx, space, invitation.invitee, &met, left)?;
    if !rest.complete {
        first.extend(
            crate::space::roster(ctx, space)?
                .into_iter()
                .map(|member| member.principal)
                .collect::<BTreeSet<_>>()
                .difference(&met),
        );
    }
    let left = room.saturating_sub(rtk_codec::to_vec(invitation)?.len());
    Ok(cards(ctx, first, left)?.cards)
}
