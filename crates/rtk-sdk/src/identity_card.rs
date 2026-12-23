//! What lets somebody who never met a principal authenticate it (PRD §4.1, §4.3): its credential,
//! device chain and newest key-transparency proof, and the postures of its devices.
//!
//! Nothing in a card is trusted because of who passed it on. The facts replay to an org root the
//! receiver pinned, every device the receiver did not hold already has to be in the transparency
//! log it follows, because a first device certifies itself and a stolen one can certify another,
//! and a posture carries its org's signature. A card therefore travels wherever two parties meet
//! first: a request to join carries the requester's, an invitation those of whoever signed it, the
//! admission data the newcomer's to all members, and a Welcome the members' to the newcomer.
//!
//! A roster is for members only (§13.9), so the members' cards wait for the Add. Those that would
//! outgrow the Welcome are left at the broker before it, sealed, as a blob of the space: only a
//! member can read it, only the Welcome holds its key, and whoever admitted the newcomer is not
//! needed for it any more.
use crate::attachment::BlobTransport;
use crate::endpoint::Ctx;
use crate::facts::{self, PrincipalFacts};
use crate::{BrokerClient, Endpoint, KtSource, MemberPosture, Result};
use rtk_proto::Signed;
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityCard {
    facts: PrincipalFacts,
    postures: Vec<Signed<MemberPosture>>,
}

/// What is not carried at all, because of its size.
const TOO_LARGE: Outcome = Outcome::CapabilityAbsent;
/// The most the newcomer's card takes of its admission data.
const MAX_CANDIDATE: usize = 64 * 1024;
/// The most the members' cards take of a Welcome.
const MAX_INLINE: usize = 256 * 1024;
/// The most a Welcome takes: every exchange that carries one relays it in one frame, of 1 MiB
/// unless the broker's operator chose more, beside its sender's own card.
const MAX_WELCOME: usize = 768 * 1024;
/// What the tree of a group takes in the MLS part of a Welcome, by member, before there is one.
pub(crate) const TREE: usize = 1024;
/// The most a newcomer takes in of cards left at the broker.
const MAX_STORED: u64 = 64 * 1024 * 1024;
/// How long cards wait at the broker: as long as an exchange can (§12.9).
const KEPT: DurationMs = DurationMs::from_days(14);
/// The cards left at the broker for the newcomers of a space.
const STORED: &str = "stored-introductions";
/// The members a Welcome introduces, by its commit.
const FOR_WELCOME: &str = "welcome-introductions";

impl IdentityCard {
    /// This endpoint's own card.
    pub(crate) fn own(ctx: &Ctx<'_>) -> Result<Self> {
        Ok(Self::of(ctx, ctx.principal()?)?.ok_or(Outcome::NotAdmitted)?)
    }

    /// What this endpoint knows of `principal`, as a stranger needs it.
    pub(crate) fn of(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<Self>> {
        let Some(facts) = facts::load(ctx.tx, principal)? else {
            return Ok(None);
        };
        let facts = facts.for_stranger();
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

    /// [`of`](Self::of) a principal that has to be introduced: a stranger refuses a card whose
    /// devices the log does not show, so it waits here for a lookup that shows them.
    fn provable(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Self> {
        let card = Self::of(ctx, principal)?.ok_or(Outcome::PolicyInputStale)?;
        if !card.facts.in_log(ctx.tx, None, ctx.now, &ctx.inner.trust)? {
            tracing::info!(target: "rtk_sdk", %principal, "the log does not show the devices of somebody to introduce");
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(card)
    }

    pub(crate) fn principal(&self) -> PrincipalId {
        self.facts.principal()
    }

    /// The log's proofs of the principal's devices, as the card was made.
    pub(crate) fn lookups(&self) -> &[facts::KtProof] {
        &self.facts.kt
    }

    /// Check the card and keep what it proves now.
    pub(crate) fn learn(self, ctx: &Ctx<'_>) -> Result<()> {
        self.learn_at(ctx, ctx.now)
    }

    /// Check the card and keep what it proves. Its credential is judged at `at`: now, or when the
    /// item that presents it was sequenced, however late this endpoint reads that.
    fn learn_at(self, ctx: &Ctx<'_>, at: Timestamp) -> Result<()> {
        let principal = self.principal();
        let held = facts::load(ctx.tx, principal)?;
        if !self
            .facts
            .in_log(ctx.tx, held.as_ref(), ctx.now, &ctx.inner.trust)?
        {
            return Err(Outcome::NotAdmitted.into());
        }
        let facts = match &held {
            Some(held) => self.facts.joined(held, ctx.now),
            None => self.facts,
        };
        match facts::record_at(ctx.tx, &ctx.inner.trust, ctx.now, at, facts) {
            // A history that parts from the one held proves nothing against it.
            Err(error) if held.is_some() && error.outcome() == Outcome::PolicyInputStale => {}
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

    /// The card of a newcomer for the members its Add is sent to. A member that does not know the
    /// newcomer judges the Add by it, so without a card nobody is added.
    pub(crate) fn candidate(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Self> {
        let card = Self::provable(ctx, principal)?;
        if rtk_codec::to_vec(&card)?.len() > MAX_CANDIDATE {
            return Err(TOO_LARGE.into());
        }
        Ok(card)
    }
}

/// Where a newcomer finds the cards that did not fit its Welcome.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredIntroductions {
    #[serde(with = "key_bytes")]
    key: Zeroizing<[u8; 32]>,
    /// The blob's name: the hash of its ciphertext.
    hash: [u8; 32],
    size: u64,
}
impl std::fmt::Debug for StoredIntroductions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredIntroductions")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}
mod key_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;
    pub fn serialize<S: Serializer>(key: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        key.serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<[u8; 32]>, D::Error> {
        <[u8; 32]>::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// The members of a space as a Welcome introduces them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Introductions {
    pub cards: Vec<IdentityCard>,
    pub stored: Option<StoredIntroductions>,
}

/// Cards left at the broker, and whose they are, for every newcomer from then on: whoever joined
/// since, or changed its devices, is introduced beside them.
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    place: StoredIntroductions,
    members: BTreeMap<PrincipalId, [u8; 32]>,
    until: Timestamp,
}
fn devices_digest(card: &IdentityCard) -> Result<[u8; 32]> {
    let facts = &card.facts;
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&(
        &facts.chain,
        &facts.removals,
        &facts.rotations,
    ))?))
}

/// The cards of all members of `space` but `newcomer`, which joins only if it can check the
/// certificate of every device in the group. Fails with `policy-input-stale` while the log does
/// not show the devices of one of them.
fn members(ctx: &mut Ctx<'_>, space: SpaceId, newcomer: PrincipalId) -> Result<Vec<IdentityCard>> {
    let members: BTreeSet<_> = crate::space::roster(ctx, space)?
        .into_iter()
        .map(|member| member.principal)
        .filter(|member| *member != newcomer)
        .collect();
    members
        .into_iter()
        .map(|member| IdentityCard::provable(ctx, member))
        .collect()
}
fn size(cards: &[IdentityCard]) -> Result<usize> {
    Ok(rtk_codec::to_vec(cards)?.len())
}

/// Who the Welcome of `newcomer` introduces, and how. Refused when the cards neither fit it nor are
/// at the broker.
pub(crate) fn introductions(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    newcomer: PrincipalId,
) -> Result<Introductions> {
    let cards = members(ctx, space, newcomer)?;
    if size(&cards)? <= MAX_INLINE {
        return Ok(Introductions {
            cards,
            stored: None,
        });
    }
    let mut stored: Stored = ctx.tx.get(STORED, space.as_bytes())?.ok_or(TOO_LARGE)?;
    // A newcomer learns who the members are, and not who left.
    let current: BTreeSet<_> = cards.iter().map(IdentityCard::principal).collect();
    let mut kept = stored.members.keys();
    if kept.any(|member| *member != newcomer && !current.contains(member)) {
        return Err(TOO_LARGE.into());
    }
    let mut rest = Vec::new();
    for card in cards {
        if stored.members.get(&card.principal()) != Some(&devices_digest(&card)?) {
            rest.push(card);
        }
    }
    if size(&rest)? > MAX_INLINE {
        return Err(TOO_LARGE.into());
    }
    stored.until = ctx.now.saturating_add(KEPT);
    ctx.tx.put(STORED, space.as_bytes(), &stored)?;
    Ok(Introductions {
        cards: rest,
        stored: Some(stored.place),
    })
}

/// Whether a Welcome with these introductions can be carried: `mls` is the size of its MLS part.
/// Nobody is added who could not be sent it (§4.3).
pub(crate) fn require_carried(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    invitation: &Signed<crate::Invitation>,
    mls: usize,
    introductions: &Introductions,
) -> Result<()> {
    // The checkpoint names the head of each device's chain.
    const HEAD: usize = 128;
    let size = [
        mls,
        crate::newcomer::state_size(ctx, space)?,
        rtk_codec::to_vec(invitation)?.len(),
        crate::space::roster(ctx, space)?.len() * HEAD,
        rtk_codec::to_vec(introductions)?.len(),
    ]
    .into_iter()
    .sum::<usize>();
    if size > MAX_WELCOME {
        return Err(TOO_LARGE.into());
    }
    Ok(())
}

/// Keep what the Welcome of `commit` introduces, if that Welcome can be carried.
pub(crate) fn hold(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: crate::OutboxId,
    invitation: &Signed<crate::Invitation>,
    mls: usize,
    introductions: &Introductions,
) -> Result<()> {
    require_carried(ctx, space, invitation, mls, introductions)?;
    ctx.tx.put(FOR_WELCOME, &commit.0, introductions)
}

/// What [`hold`] kept for `commit`.
pub(crate) fn take_held(ctx: &Ctx<'_>, commit: crate::OutboxId) -> Result<Introductions> {
    let held = ctx.tx.get(FOR_WELCOME, &commit.0)?.unwrap_or_default();
    ctx.tx.delete(FOR_WELCOME, &commit.0)?;
    Ok(held)
}

/// Whom an invitation introduces: whoever signed it or its policy, or founded the space. The other
/// members show themselves to somebody who joined, and whoever redeemed a link sees only the two
/// whose signatures it has to check (§13.9).
pub(crate) fn for_invitation(
    ctx: &Ctx<'_>,
    invitation: &crate::Invitation,
) -> Result<Vec<IdentityCard>> {
    let mut signers = BTreeSet::from([invitation.inviter, invitation.policy.creator]);
    if invitation.link.is_none() {
        let author = invitation.policy_statement.statement.creator_device;
        signers.extend(facts::principal_of(ctx.tx, author)?);
    }
    signers
        .into_iter()
        .filter_map(|signer| IdentityCard::of(ctx, signer).transpose())
        .collect()
}

impl Endpoint {
    /// Meet whoever signed `invitation`, and see with `kt` that the log still lists the device it
    /// came from: one that was removed holds an old lookup that shows it.
    pub(crate) async fn meet_inviter(
        &self,
        kt: Option<&KtSource>,
        invitation: &crate::Invitation,
        cards: Vec<IdentityCard>,
    ) -> Result<()> {
        self.run_changed(move |ctx| cards.into_iter().try_for_each(|card| card.take(ctx)))
            .await?;
        let Some(kt) = kt else {
            return Ok(());
        };
        let (inviter, device) = (invitation.inviter, invitation.inviter_device);
        self.refresh_aged_lookup(kt, inviter).await?;
        self.run(move |ctx| {
            let listed = facts::load(ctx.tx, inviter)?
                .ok_or(Outcome::NotAdmitted)?
                .lists(ctx.tx, device, ctx.now, &ctx.inner.trust)?;
            if !listed {
                return Err(Outcome::PolicyInputStale.into());
            }
            Ok(())
        })
        .await
    }

    /// Get ready to admit `newcomer` to `space`: read from `kt` what the log has to show of it and
    /// of the members, and leave the members' cards at the broker if a Welcome does not hold them.
    /// Refuses, before anybody is added, when the newcomer could not be introduced to them.
    pub async fn prepare_introductions(
        &self,
        client: &BrokerClient,
        kt: Option<&KtSource>,
        space: SpaceId,
        newcomer: PrincipalId,
    ) -> Result<()> {
        if let Some(kt) = kt {
            self.refresh_members(kt, space, newcomer).await?;
        }
        let large = self
            .run(move |ctx| {
                // A direct space goes live with the answer, and its two people know each other.
                if crate::space::find(ctx.tx, space)?.is_none() {
                    return Ok(None);
                }
                match introductions(ctx, space, newcomer) {
                    Ok(_) => return Ok(None),
                    Err(error) if error.outcome() == TOO_LARGE => {}
                    Err(error) => return Err(error),
                }
                let cards = members(ctx, space, newcomer)?;
                let digests = cards
                    .iter()
                    .map(|card| Ok((card.principal(), devices_digest(card)?)))
                    .collect::<Result<BTreeMap<_, _>>>()?;
                Ok(Some((rtk_codec::to_vec(&cards)?, digests)))
            })
            .await?;
        let Some((cards, members)) = large else {
            return Ok(());
        };
        let blob = self
            .prepare_attachment(
                space,
                std::io::Cursor::new(cards),
                "introductions".into(),
                "application/octet-stream".into(),
                MAX_STORED,
                client,
            )
            .await?
            .attachment;
        let place = StoredIntroductions {
            key: Zeroizing::new(*blob.sealed.key.expose_secret()),
            hash: blob.sealed.ciphertext_hash,
            size: blob.size,
        };
        self.run(move |ctx| {
            if let Some(older) = ctx.tx.get::<Stored>(STORED, space.as_bytes())? {
                // A Welcome that names it may still be on its way.
                let replaced = [space.as_bytes().as_slice(), &older.place.hash].concat();
                ctx.tx.put(STORED, &replaced, &older)?;
            }
            let until = ctx.now.saturating_add(KEPT);
            ctx.tx.put(
                STORED,
                space.as_bytes(),
                &Stored {
                    place,
                    members,
                    until,
                },
            )
        })
        .await
    }

    /// Take the cards back from the broker that nobody can be waiting for any more.
    pub(crate) async fn discard_introductions(&self, client: &BrokerClient) -> Result<()> {
        let lapsed = self
            .run(|ctx| {
                Ok(ctx
                    .tx
                    .scan::<Stored>(STORED, &[])?
                    .into_iter()
                    .filter(|(_, stored)| stored.until <= ctx.now)
                    .map(|(key, stored)| (key, stored.place.hash))
                    .collect::<Vec<_>>())
            })
            .await?;
        for (key, hash) in lapsed {
            let space = SpaceId::from_bytes(crate::store::exact(
                key.get(..16).unwrap_or_default(),
                "stored introductions key",
            )?);
            let gone: Result<rtk_broker::wire::Accepted> = client
                .request(
                    &rtk_broker::blob::BlobDelete { space, blob: hash },
                    std::time::Duration::from_secs(10),
                )
                .await;
            match gone {
                // This device may have left the space, whose blobs go with it.
                Err(error)
                    if !matches!(error.outcome(), Outcome::NotFound | Outcome::PolicyDenied) =>
                {
                    return Err(error);
                }
                _ => {}
            }
            self.run(move |ctx| ctx.tx.delete(STORED, &key)).await?;
        }
        Ok(())
    }

    /// Read who the members are where `welcome` says their cards are at the broker. Call it before
    /// [`accept_welcome`](Self::accept_welcome), which checks the certificate of every member.
    pub async fn meet_members<B: BlobTransport>(
        &self,
        welcome: &crate::Welcome,
        blobs: &B,
    ) -> Result<()> {
        let Some(place) = welcome.stored.clone() else {
            return Ok(());
        };
        if place.size > MAX_STORED {
            return Err(TOO_LARGE.into());
        }
        let sealed = rtk_crypto::SealedAttachment {
            key: rtk_crypto::AttachmentKey::from_bytes(*place.key),
            ciphertext_hash: place.hash,
        };
        let space = welcome.invitation.statement.space;
        let cards = self.fetch_sealed(space, &sealed, place.size, blobs).await?;
        self.run_changed(move |ctx| {
            let cards: Vec<IdentityCard> = rtk_codec::from_slice_with_limits(
                &cards,
                rtk_codec::Limits {
                    max_size: cards.len(),
                    max_depth: 64,
                    max_seq_len: 1 << 16,
                },
            )?;
            for card in cards {
                card.take(ctx)?;
            }
            Ok(())
        })
        .await
    }
}
