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
use crate::{BrokerClient, Endpoint, KtSource, MemberPosture, Result, SdkError};
use rtk_env::log::{Step, note};
use rtk_proto::{DeviceCertificate, Signed};
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityCard {
    facts: PrincipalFacts,
    postures: Vec<Signed<MemberPosture>>,
}

/// What is not carried at all, because of its size.
pub(crate) const TOO_LARGE: Outcome = Outcome::CapabilityAbsent;
/// The most the newcomer's card takes of its admission data.
const MAX_CANDIDATE: usize = 64 * 1024;
/// The most the members' cards take of a Welcome.
const MAX_INLINE: usize = 256 * 1024;
/// The most a Welcome takes: every exchange that carries one relays it in one frame, of 1 MiB
/// unless the broker's operator chose more, beside its sender's own card.
pub(crate) const MAX_WELCOME: usize = 768 * 1024;
/// What the tree of a group takes in the MLS part of a Welcome, by member, before there is one.
pub(crate) const TREE: usize = 1024;
/// The most a newcomer takes in of cards left at the broker.
const MAX_STORED: u64 = 64 * 1024 * 1024;
/// The most cards an invitation brings: one for each signer [`for_invitation`] names.
const MAX_INVITATION: usize = 3;
const WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// The cards left at the broker for the newcomers of a space.
const SNAPSHOT: &str = "introduction-card-snapshot";
const STORED: &str = "stored-introductions";
/// The members a Welcome introduces, by its commit.
const FOR_WELCOME: &str = "welcome-introductions";
/// Whom a newcomer met by the cards at the broker, by their blob.
const MET: &str = "met-introductions";

impl IdentityCard {
    /// This endpoint's own card.
    pub(crate) fn own(ctx: &Ctx<'_>) -> Result<Self> {
        Ok(Self::of(ctx, ctx.principal()?)?.ok_or(Outcome::NotAdmitted)?)
    }

    /// This endpoint's own card for a stranger that judges it once. `policy-input-stale` until the log
    /// shows this device.
    pub(crate) fn own_proven(ctx: &Ctx<'_>) -> Result<Self> {
        let device = ctx.identity()?.certificate.statement;
        Self::provable(ctx, device.principal, std::slice::from_ref(&device))
    }

    /// Whether a stranger can believe this endpoint's own card: the log shows this device.
    pub(crate) fn own_in_log(ctx: &Ctx<'_>) -> Result<bool> {
        let device = ctx.identity()?.certificate.statement;
        let card = Self::judged(ctx, device.principal, std::slice::from_ref(&device))?;
        Ok(card.is_ok())
    }

    /// What this endpoint knows of `principal`, as a stranger needs it. What the log does not show
    /// yet stays out, unless nothing is left then: whoever knows the principal may still use it.
    pub(crate) fn of(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<Self>> {
        let Some(facts) = facts::load(ctx.tx, principal)? else {
            return Ok(None);
        };
        let facts = match facts.clone().for_stranger(&[]) {
            Some(shown) => shown,
            None => facts.with_newest_lookup(),
        };
        Self::with_postures(ctx, facts).map(Some)
    }

    fn with_postures(ctx: &Ctx<'_>, facts: PrincipalFacts) -> Result<Self> {
        let mut postures = Vec::new();
        for entry in &facts.chain {
            let device = entry.certificate.statement.device;
            postures.extend(crate::posture::signed(
                ctx.tx,
                &ctx.inner.trust,
                (facts.principal(), device),
                ctx.now,
            )?);
        }
        Ok(Self { facts, postures })
    }

    /// The card of a principal that has to be introduced, with all of `devices`: a stranger refuses
    /// one whose devices the log does not show, so it waits here for a lookup that shows them.
    fn provable(
        ctx: &Ctx<'_>,
        principal: PrincipalId,
        devices: &[DeviceCertificate],
    ) -> Result<Self> {
        Self::judged(ctx, principal, devices)?.map_err(|why| {
            note!(
                Warn,
                Step::Introductions,
                "nobody who never met this principal can be introduced to it",
                principal,
                device_not_listed = why == HoldReason::DeviceNotListed,
                log_not_read = why == HoldReason::LogNotRead,
                org_not_trusted = why == HoldReason::OrgNotTrusted
            );
            Outcome::PolicyInputStale.into()
        })
    }

    fn judged(
        ctx: &Ctx<'_>,
        principal: PrincipalId,
        devices: &[DeviceCertificate],
    ) -> Result<std::result::Result<Self, HoldReason>> {
        let (now, trust) = (ctx.now, &ctx.inner.trust);
        let Some(held) = facts::load(ctx.tx, principal)?.filter(|f| f.newest_lookup().is_some())
        else {
            return Ok(Err(HoldReason::LogNotRead));
        };
        let Some(facts) = held.for_stranger(devices) else {
            return Ok(Err(HoldReason::DeviceNotListed));
        };
        if !facts.in_log(ctx.tx, None, now, trust)? {
            return Ok(Err(HoldReason::DeviceNotListed));
        }
        let (credential, authority) = (&facts.credential, &facts.authority);
        let signed = crate::trust::verify_departed(ctx.tx, trust, credential, authority, now);
        if crate::receive::verdict(signed)?.is_err() {
            return Ok(Err(HoldReason::OrgNotTrusted));
        }
        Self::with_postures(ctx, facts).map(Ok)
    }

    pub(crate) fn principal(&self) -> PrincipalId {
        self.facts.principal()
    }

    pub(crate) fn org(&self) -> rtk_types::OrgId {
        self.facts.credential.statement.org
    }

    /// Add what the log shows of the principal now. It is verified with the rest of the card.
    pub(crate) fn shown_by(&mut self, proof: facts::KtProof) {
        self.facts.kt.push(proof);
    }

    /// The log's proofs of the principal's devices, as the card was made.
    pub(crate) fn lookups(&self) -> &[facts::KtProof] {
        &self.facts.kt
    }

    /// Check the card and keep what it proves.
    pub(crate) fn learn(self, ctx: &Ctx<'_>) -> Result<()> {
        crate::partner::check_home(&ctx.inner.trust, &self.facts.credential.statement)?;
        self.learn_at(ctx, ctx.now)
    }

    /// Whether this device's clock has come to the dates from which on the card counts. By a clock that
    /// is behind, nothing in it holds: whoever needs the card judges it later, and it says nothing
    /// against anybody until then.
    pub(crate) fn begun(&self, now: Timestamp) -> Result<()> {
        let of_person = [
            self.facts.credential.statement.issued_at,
            self.facts.authority.issued_at,
        ];
        let of_devices = self.postures.iter().map(|posture| posture.statement.at);
        match of_person.into_iter().chain(of_devices).max() {
            Some(date) if date.is_ahead_of(now) => Err(SdkError::ClocksApart),
            Some(date) if date > now => Err(SdkError::DatedAhead),
            _ => Ok(()),
        }
    }

    /// [`learn`](Self::learn) from an item sequenced at `at`: the credential is judged as it stood
    /// then, however late this endpoint reads the item.
    fn learn_at(self, ctx: &Ctx<'_>, at: Timestamp) -> Result<()> {
        self.learn_with(ctx, |facts| {
            facts::record_at(ctx.tx, &ctx.inner.trust, ctx.now, at, facts)
        })
    }

    /// [`take`](Self::take) of somebody who is a member already. Its card shows whose the leaves in
    /// the group are, and a credential that has run out still says that. Whoever asks for more than
    /// that checks the credential itself (§4.3).
    pub(crate) fn take_member(self, ctx: &Ctx<'_>) -> Result<()> {
        crate::partner::check_home(&ctx.inner.trust, &self.facts.credential.statement)?;
        let principal = self.principal();
        let learned = self.learn_with(ctx, |facts| {
            facts::record_signer(ctx.tx, &ctx.inner.trust, ctx.now, facts)
        });
        Self::taken(principal, learned)
    }

    fn learn_with(
        self,
        ctx: &Ctx<'_>,
        record: impl FnOnce(PrincipalFacts) -> Result<()>,
    ) -> Result<()> {
        let principal = self.principal();
        // What another org claimed of this person is no part of their history, and its log says
        // nothing about this one. Which of the two stands is for the record to decide.
        let org = self.org();
        let held =
            facts::load(ctx.tx, principal)?.filter(|held| held.credential.statement.org == org);
        if !self
            .facts
            .in_log(ctx.tx, held.as_ref(), ctx.now, &ctx.inner.trust)?
        {
            return Err(Outcome::NotAdmitted.into());
        }
        let facts = match &held {
            Some(held) => self.facts.with_last_issued(held, ctx.now),
            None => self.facts,
        };
        match crate::device_history::take_card(ctx, facts, record) {
            // One that says less than what is held, or another first code, proves nothing against it.
            Err(error) if held.is_some() && error.outcome() == Outcome::PolicyInputStale => {}
            result => result?,
        }
        for posture in self.postures {
            // One that does not verify grants no class (§4.8), and refuses nobody.
            if posture.statement.principal == principal
                && let Err(outcome) = crate::receive::verdict(crate::posture::keep(ctx, posture))?
            {
                note!(
                    Debug,
                    Step::Introductions,
                    "presented posture not recorded",
                    principal,
                    outcome
                );
            }
        }
        Ok(())
    }

    /// [`learn`](Self::learn) of somebody the receiver can do without: a card that does not hold
    /// refuses nobody, and whoever needs those facts judges by what it has, or waits.
    pub(crate) fn take(self, ctx: &Ctx<'_>) -> Result<()> {
        self.take_at(ctx, ctx.now)
    }

    /// [`take`](Self::take) a card presented in an item sequenced at `at`.
    pub(crate) fn take_at(self, ctx: &Ctx<'_>, at: Timestamp) -> Result<()> {
        crate::partner::check_home(&ctx.inner.trust, &self.facts.credential.statement)?;
        Self::taken(self.principal(), self.learn_at(ctx, at))
    }

    fn taken(principal: PrincipalId, learned: Result<()>) -> Result<()> {
        if let Err(outcome) = crate::receive::verdict(learned)? {
            note!(
                Debug,
                Step::Introductions,
                "identity card not recorded",
                principal,
                outcome
            );
        }
        Ok(())
    }

    /// The card of a newcomer for the members its Add is sent to. A member that does not know the
    /// newcomer judges the Add by it, so without a card nobody is added.
    pub(crate) fn candidate(ctx: &Ctx<'_>, device: &DeviceCertificate) -> Result<Self> {
        let card = Self::provable(ctx, device.principal, std::slice::from_ref(device))?;
        if rtk_codec::to_vec(&card)?.len() > MAX_CANDIDATE {
            return Err(TOO_LARGE.into());
        }
        Ok(card)
    }
}

/// Why nobody who never met a member can be introduced to it, and so cannot join its spaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldReason {
    /// The log does not list a device it has in the space, or shows no state of its devices this
    /// endpoint knows of: it was removed, or its publication is under way.
    DeviceNotListed,
    /// The log was not read for it yet.
    LogNotRead,
    /// The root of its org was declared compromised, or is not pinned here.
    OrgNotTrusted,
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

/// Cards left at the broker, and what they say of whom, for every newcomer of the next weeks: whoever
/// joined since, or has something new to show, is introduced beside them.
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    newcomer: PrincipalId,
    devices: BTreeSet<rtk_types::DeviceId>,
    place: StoredIntroductions,
    members: BTreeMap<PrincipalId, [u8; 32]>,
    until: Timestamp,
}
/// What a card says of its principal, however often the log repeated it since.
fn digest(card: &IdentityCard) -> Result<[u8; 32]> {
    let facts = PrincipalFacts {
        kt: Vec::new(),
        ..card.facts.clone()
    };
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&facts)?))
}

/// The cards of all members of `space` but `newcomer`, which joins only if it can check the
/// certificate of every device in the group. Fails with `policy-input-stale` while the log does
/// not show the devices of one of them.
fn members(ctx: &mut Ctx<'_>, space: SpaceId, newcomer: PrincipalId) -> Result<Vec<IdentityCard>> {
    devices_of_members(crate::space::roster(ctx, space)?)
        .into_iter()
        .filter(|(member, _)| *member != newcomer)
        .map(|(member, devices)| IdentityCard::provable(ctx, member, &devices))
        .collect()
}
fn devices_of_members(
    roster: Vec<DeviceCertificate>,
) -> BTreeMap<PrincipalId, Vec<DeviceCertificate>> {
    let mut members: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for device in roster {
        members.entry(device.principal).or_default().push(device);
    }
    members
}
fn size(cards: &[IdentityCard]) -> Result<usize> {
    Ok(rtk_codec::to_vec(cards)?.len())
}

/// Prefer a confirmed snapshot. Without one, carry every card inline
/// if the actual Welcome can fit them (checked by require_carried).
pub(crate) fn introductions(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    newcomer: PrincipalId,
) -> Result<Introductions> {
    match prepared(ctx, space, newcomer) {
        Err(error) if error.outcome() == Outcome::CasConflict => {
            let cards = members(ctx, space, newcomer)?;
            if size(&cards)? > MAX_WELCOME {
                return Err(SdkError::CardsPending);
            }
            Ok(Introductions {
                cards,
                stored: None,
            })
        }
        result => result,
    }
}

fn invitees(ctx: &Ctx<'_>, newcomer: PrincipalId) -> Result<BTreeSet<rtk_types::DeviceId>> {
    let facts = facts::load(ctx.tx, newcomer)?.ok_or(Outcome::PolicyInputStale)?;
    let devices = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    Ok(devices.active_devices().collect())
}

fn prepared(ctx: &mut Ctx<'_>, space: SpaceId, newcomer: PrincipalId) -> Result<Introductions> {
    let cards = members(ctx, space, newcomer)?;
    if size(&cards)? <= MAX_INLINE {
        return Ok(Introductions {
            cards,
            stored: None,
        });
    }
    let stored: Stored = ctx
        .tx
        .get(STORED, space.as_bytes())?
        .ok_or(Outcome::CasConflict)?;
    if stored.newcomer != newcomer
        || stored.devices != invitees(ctx, newcomer)?
        || stored.until
            < ctx.now.saturating_add(rtk_broker::blob::card_window(
                ctx.operational()?.airlock_window,
            ))
        || !ctx.tx.exists(SNAPSHOT, &stored.place.hash)?
    {
        return Err(Outcome::CasConflict.into());
    }
    // A newcomer learns who the members are, and not who left.
    let current: BTreeSet<_> = cards.iter().map(IdentityCard::principal).collect();
    let mut kept = stored.members.keys();
    if kept.any(|member| *member != newcomer && !current.contains(member)) {
        return Err(Outcome::CasConflict.into());
    }
    let mut rest = Vec::new();
    for card in cards {
        if stored.members.get(&card.principal()) != Some(&digest(&card)?) {
            rest.push(card);
        }
    }
    if size(&rest)? > MAX_INLINE {
        return Err(Outcome::CasConflict.into());
    }
    Ok(Introductions {
        cards: rest,
        stored: Some(stored.place),
    })
}

/// For an offline recipient, include the same snapshot the online Welcome points at.
/// Later arrivals are not disclosed and updated inline cards supersede the snapshot.
pub(crate) fn portable(ctx: &Ctx<'_>, mut welcome: crate::Welcome) -> Result<crate::Welcome> {
    if let Some(place) = welcome.stored.take() {
        let bytes: serde_bytes::ByteBuf = ctx
            .tx
            .get(SNAPSHOT, &place.hash)?
            .ok_or(Outcome::PolicyInputStale)?;
        let cards: Vec<IdentityCard> = crate::store::decode(&bytes)?;
        let inline: BTreeSet<_> = welcome
            .introductions
            .iter()
            .map(IdentityCard::principal)
            .collect();
        welcome.introductions.extend(
            cards
                .into_iter()
                .filter(|card| !inline.contains(&card.principal())),
        );
    }
    Ok(welcome)
}

/// The members `welcome` introduces: in it, and at the broker as [`Endpoint::meet_members`] read them.
pub(crate) fn introduced(ctx: &Ctx<'_>, welcome: &crate::Welcome) -> Result<BTreeSet<PrincipalId>> {
    let mut introduced: BTreeSet<_> = welcome
        .introductions
        .iter()
        .map(IdentityCard::principal)
        .collect();
    if let Some(place) = &welcome.stored {
        let met: Vec<(PrincipalId, Vec<DeviceId>)> =
            ctx.tx.get(MET, &place.hash)?.unwrap_or_default();
        introduced.extend(met.into_iter().map(|(member, _)| member));
    }
    Ok(introduced)
}

/// Whether a Welcome with these introductions can be carried: `mls` is the size of its MLS part.
/// Nobody is added who could not be sent it (§4.3).
pub(crate) fn require_carried(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    offer: &crate::JoinOffer,
    admission: &crate::space::AdmissionData,
    mls: usize,
    introductions: &Introductions,
) -> Result<()> {
    // The checkpoint can also name former senders. Count the actual heads
    // and reserve space for the committer's next head, the signed control
    // header, annotation, checkpoint envelope and Welcome field framing.
    const ENVELOPE: usize = 4096;
    let size = mls
        + crate::newcomer::projected_size(ctx, space, admission)?
        + rtk_codec::to_vec(&offer.invitation)?.len()
        + rtk_codec::to_vec(&crate::chain::heads(ctx.tx, space)?)?.len()
        + rtk_codec::to_vec(introductions)?.len()
        + ENVELOPE;
    if size > MAX_WELCOME {
        if introductions.stored.is_none()
            && rtk_codec::to_vec(&introductions.cards)?.len() > MAX_INLINE
        {
            return Err(SdkError::CardsPending);
        }
        return Err(TOO_LARGE.into());
    }
    Ok(())
}

/// Keep what the Welcome of `commit` introduces, if that Welcome can be carried.
pub(crate) fn hold(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: crate::OutboxId,
    offer: &crate::JoinOffer,
    admission: &crate::space::AdmissionData,
    mls: usize,
    introductions: &Introductions,
) -> Result<()> {
    require_carried(ctx, space, offer, admission, mls, introductions)?;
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
        signers.extend(facts::signed_by(
            ctx.tx,
            author,
            &invitation.policy_statement,
        )?);
    }
    signers
        .into_iter()
        .filter_map(|signer| IdentityCard::of(ctx, signer).transpose())
        .collect()
}

impl Endpoint {
    /// The members of `space` nobody new can be introduced to, and why. While there is one, only
    /// people who know it can join.
    pub async fn introduction_holds(
        &self,
        space: SpaceId,
    ) -> Result<Vec<(PrincipalId, HoldReason)>> {
        self.run(move |ctx| {
            let mut holds = Vec::new();
            let roster = crate::space::shown_roster(ctx, space)?;
            for (member, devices) in devices_of_members(roster) {
                if let Err(why) = IdentityCard::judged(ctx, member, &devices)? {
                    holds.push((member, why));
                }
            }
            Ok(holds)
        })
        .await
    }

    /// Meet whoever signed `invitation`, and see with `kt` that the log still lists the device it
    /// came from: one that was removed holds an old lookup that shows it.
    pub(crate) async fn meet_inviter(
        &self,
        kt: Option<&KtSource>,
        invitation: &crate::Invitation,
        cards: Vec<IdentityCard>,
    ) -> Result<()> {
        if cards.len() > MAX_INVITATION {
            return Err(Outcome::Malformed.into());
        }
        let (inviter, device) = (invitation.inviter, invitation.inviter_device);
        let missing = self
            .run_changed(move |ctx| {
                let mut sender = None;
                for card in cards {
                    card.begun(ctx.now)?;
                    if card.principal() == inviter {
                        sender = Some(card.clone());
                    }
                    card.take(ctx)?;
                }
                Ok(if facts::load(ctx.tx, inviter)?.is_none() {
                    sender
                } else {
                    None
                })
            })
            .await?;
        let Some(kt) = kt else {
            return Ok(());
        };
        // A named handoff has no enclosing introduction to refresh. If the card
        // predates a witnessed lookup, there is no stored principal to refresh yet.
        if let Some(card) = missing {
            self.learn_with_lookup(kt, card).await?;
        }
        let answered = match self.refresh_aged_lookup(kt, inviter).await {
            // Whoever answers for the log is not trusted. What the log did not sign is no word of it,
            // so it ends nothing either.
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::SignatureInvalid | Outcome::Malformed
                ) =>
            {
                note!(
                    Debug,
                    Step::Introductions,
                    "answer is not the log's",
                    inviter,
                    outcome = error.outcome()
                );
                false
            }
            answered => answered?,
        };
        if !answered {
            return Err(Outcome::PolicyInputStale.into());
        }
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

    /// This endpoint's own card, for somebody who may never have met it. `kt` is where it reads what
    /// the log shows of itself; `policy-input-stale` until that is this device, because nobody would
    /// believe the card before.
    pub async fn own_card(&self, kt: Option<&KtSource>) -> Result<IdentityCard> {
        let refreshed = match kt {
            Some(kt) => self.refresh_own_lookup(kt).await,
            None => Ok(()),
        };
        self.run(move |ctx| {
            // A log that does not answer now takes nothing from the word of it that is held.
            if !IdentityCard::own_in_log(ctx)? {
                refreshed?;
                return Err(Outcome::PolicyInputStale.into());
            }
            IdentityCard::own(ctx)
        })
        .await
    }

    /// Meet `invitee` by the card it sent with its answer. A card of anybody else introduces nobody.
    pub async fn meet_invitee(&self, invitee: PrincipalId, card: IdentityCard) -> Result<()> {
        if card.principal() != invitee {
            return Err(Outcome::NotAdmitted.into());
        }
        self.run_changed(move |ctx| card.learn(ctx)).await
    }

    /// Meet the named invitee even when the reply was sealed before the partner
    /// had a witnessed lookup. A retry reads the log, not another copy of that reply.
    pub async fn meet_invitee_with_log(
        &self,
        kt: Option<&KtSource>,
        invitee: PrincipalId,
        card: IdentityCard,
    ) -> Result<()> {
        let Some(kt) = kt else {
            return self.meet_invitee(invitee, card).await;
        };
        match self.meet_invitee(invitee, card.clone()).await {
            Err(error) if error.outcome() == Outcome::PolicyInputStale => {
                self.learn_with_lookup(kt, card).await
            }
            result => result,
        }
    }

    async fn learn_with_lookup(&self, kt: &KtSource, mut card: IdentityCard) -> Result<()> {
        let (_, proof) = self.proof_of_stranger(kt, card.principal()).await?;
        card.shown_by(proof);
        self.run_changed(move |ctx| card.learn(ctx)).await
    }

    /// Invite `invitee` to `space` by a way of the caller's own, with what a principal that never met
    /// this one needs to check it ([`consider_handoff`](Self::consider_handoff)). It waits for the
    /// log as [`own_card`](Self::own_card) does.
    pub async fn invite_handoff(
        &self,
        kt: Option<&KtSource>,
        space: SpaceId,
        invitee: PrincipalId,
    ) -> Result<crate::JoinHandoff> {
        self.own_card(kt).await?;
        self.run(move |ctx| {
            let invitation = crate::space::invite(ctx, space, invitee, None)?;
            let cards = for_invitation(ctx, &invitation.statement)?;
            Ok(crate::JoinHandoff::Invitation(invitation, cards))
        })
        .await
    }

    /// Consider an invitation to `space` that [`invite_handoff`](Self::invite_handoff) made, from
    /// somebody this endpoint may never have met. One to another space or for another principal
    /// introduces nobody.
    ///
    /// The caller answers for `space`: a service's operator named it as one the service serves, so
    /// the operator is not asked again. A rule in the service's manifest still decides.
    pub async fn consider_handoff(
        &self,
        kt: Option<&KtSource>,
        space: SpaceId,
        handoff: crate::JoinHandoff,
    ) -> Result<crate::JoinDecision> {
        let crate::JoinHandoff::Invitation(invitation, cards) = handoff else {
            return Err(Outcome::Malformed.into());
        };
        let me = self.run(|ctx| ctx.principal()).await?;
        if invitation.statement.space != space || invitation.statement.invitee != me {
            return Err(Outcome::NotAdmitted.into());
        }
        self.meet_inviter(kt, &invitation.statement, cards).await?;
        self.run(move |ctx| crate::space::consider_named(ctx, invitation))
            .await
    }

    /// Join `space` by the Welcome that answers what [`consider_handoff`](Self::consider_handoff)
    /// accepted. The caller answers for `space` as it did there.
    pub async fn accept_handoff(&self, space: SpaceId, welcome: crate::Welcome) -> Result<SpaceId> {
        if welcome.invitation.statement.space != space {
            return Err(Outcome::NotAdmitted.into());
        }
        self.take_welcome(welcome, true).await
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
        // Nobody is admitted on stale authority (§5.1), and a device that did nothing else for a
        // few minutes holds no other: without this it would admit nobody until it is started again.
        if self
            .require_fresh_authority()
            .await
            .is_err_and(|error| error.outcome() == Outcome::PolicyInputStale)
        {
            client.refresh_authority().await?;
        }
        if let Some(kt) = kt {
            self.refresh_members(kt, space, newcomer).await?;
        }
        let large = self
            .run(move |ctx| {
                // A direct space goes live with the answer, and its two people know each other.
                if crate::space::find(ctx.tx, space)?.is_none() {
                    return Ok(None);
                }
                match prepared(ctx, space, newcomer) {
                    Ok(_) => return Ok(None),
                    Err(error) if error.outcome() == Outcome::CasConflict => {}
                    Err(error) => return Err(error),
                }
                let cards = members(ctx, space, newcomer)?;
                let digests = cards
                    .iter()
                    .map(|card| Ok((card.principal(), digest(card)?)))
                    .collect::<Result<BTreeMap<_, _>>>()?;
                Ok(Some((
                    rtk_codec::to_vec(&cards)?,
                    digests,
                    invitees(ctx, newcomer)?,
                )))
            })
            .await?;
        let Some((cards, members, devices)) = large else {
            return Ok(());
        };
        // Count from before the upload so the reusable interval never
        // includes time spent transferring or confirming the snapshot.
        // Allow a day for upload and reuse. The broker allows a further
        // day of clock difference, without extending this stored deadline.
        let window =
            rtk_broker::blob::card_window(self.operational_defaults().await?.airlock_window);
        let until = self
            .now()
            .saturating_add(window)
            .saturating_add(DurationMs::from_days(1));
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Introductions,
            "keeping member cards through the exchange and Welcome delivery window",
            space,
            until
        );
        let blob = self
            .prepare_upload(
                space,
                std::io::Cursor::new(cards.clone()),
                "introductions".into(),
                "application/octet-stream".into(),
                MAX_STORED,
                client,
                Some(rtk_broker::blob::CardPackage {
                    devices: devices.clone(),
                    until,
                }),
            )
            .await?
            .attachment;
        let place = StoredIntroductions {
            key: Zeroizing::new(*blob.sealed.key.expose_secret()),
            hash: blob.sealed.ciphertext_hash,
            size: blob.size,
        };
        self.run(move |ctx| {
            ctx.tx
                .put(SNAPSHOT, &place.hash, serde_bytes::Bytes::new(&cards))?;
            if let Some(older) = ctx.tx.get::<Stored>(STORED, space.as_bytes())? {
                // A Welcome that names it may still be on its way.
                let replaced = [space.as_bytes().as_slice(), &older.place.hash].concat();
                ctx.tx.put(STORED, &replaced, &older)?;
            }
            ctx.tx.put(
                STORED,
                space.as_bytes(),
                &Stored {
                    newcomer,
                    devices,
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
                let mut due = Vec::new();
                for (key, stored) in ctx.tx.scan::<Stored>(STORED, &[])? {
                    let hash = stored.place.hash;
                    if stored.until <= ctx.now && crate::attachment::deletion_due(ctx, &hash)? {
                        let space = SpaceId::from_bytes(crate::store::exact(
                            key.get(..16).unwrap_or_default(),
                            "stored introductions key",
                        )?);
                        due.push((key, space, hash));
                    }
                }
                Ok(due)
            })
            .await?;
        let mut failure = None;
        for (key, space, hash) in lapsed {
            let gone: Result<rtk_broker::wire::Accepted> = client
                .request(&rtk_broker::blob::BlobDelete { space, blob: hash }, WAIT)
                .await;
            // The broker may have deleted them itself, or no longer serve this device.
            if let Err(error) = gone
                && !matches!(error.outcome(), Outcome::NotFound | Outcome::PolicyDenied)
            {
                self.run(move |ctx| crate::attachment::defer_deletion(ctx, &hash))
                    .await?;
                failure.get_or_insert(error);
                continue;
            }
            self.run(move |ctx| {
                crate::attachment::clear_deletion_retry(ctx, &hash)?;
                ctx.tx.delete(SNAPSHOT, &hash)?;
                if ctx
                    .tx
                    .get::<Stored>(STORED, &key)?
                    .is_some_and(|current| current.place.hash == hash)
                {
                    ctx.tx.delete(STORED, &key)?;
                }
                Ok(())
            })
            .await?;
        }
        failure.map_or(Ok(()), Err)
    }

    /// Meet the members `welcome` introduces, those at the broker included, before
    /// [`accept_welcome`](Self::accept_welcome) checks the certificate of each. Whoever introduces
    /// them may hold an old word of the log's, so with `kt` the log is asked itself about every member
    /// whose lookup is older than an admission may rest on (§4.3 check (b)).
    ///
    /// `policy-input-stale` while the log does not answer for all of them, and while the card of one
    /// this device never met is dated ahead of its clock. `not-admitted` when it no
    /// longer lists a device a card shows as active: the Welcome is for a group that had it, so asking
    /// again helps once the space has removed that device. One it lists under another key changed its
    /// key since the card was made, which the space tells its members.
    pub async fn meet_members<B: BlobTransport>(
        &self,
        welcome: &crate::Welcome,
        blobs: &B,
        kt: Option<&KtSource>,
    ) -> Result<()> {
        let mut met = self.meet_begun(welcome.introductions.clone()).await?;
        if let Some(place) = welcome.stored.clone() {
            let hash = place.hash;
            // A step that waited for the log is taken again, and what was read is known by then.
            let known = self.run(move |ctx| ctx.tx.get(MET, &hash)).await?;
            met.extend(match known {
                Some(known) => known,
                None => {
                    let space = welcome.invitation.statement.space;
                    let cards = self.fetch_cards(space, place, blobs).await?;
                    let met = self.meet_begun(cards).await?;
                    let shown = met.clone();
                    self.run(move |ctx| ctx.tx.put(MET, &hash, &shown)).await?;
                    met
                }
            });
        }
        let Some(kt) = kt else {
            return Ok(());
        };
        let asked: Vec<_> = met.iter().map(|(member, _)| *member).collect();
        let unanswered = self.refresh_old_lookups(kt, asked).await?;
        if unanswered > 0 {
            note!(
                Info,
                Step::Introductions,
                "a join waits for the log's word on the members",
                members = unanswered
            );
            return Err(Outcome::PolicyInputStale.into());
        }
        self.run(move |ctx| {
            for (member, devices) in met {
                let Some(facts) = facts::load(ctx.tx, member)? else {
                    continue;
                };
                for device in devices {
                    let listed = facts.newest_lookup().is_some_and(|proof| {
                        let mut listed = proof.lookup.entry.devices.iter();
                        listed.any(|listed| listed.device == device)
                    });
                    if !listed {
                        note!(Warn, Step::Admission, "the log no longer lists a device of a member; asking to join again works once the space has removed it", principal = member, device);
                        return Err(Outcome::NotAdmitted.into());
                    }
                }
            }
            Ok(())
        })
        .await
    }

    /// [`meet`](Self::meet) once every card of somebody new counts by this device's clock. One left out
    /// for its date would be missing for good, since what was met is noted.
    async fn meet_begun(
        &self,
        cards: Vec<IdentityCard>,
    ) -> Result<Vec<(PrincipalId, Vec<DeviceId>)>> {
        let cards = self
            .run(move |ctx| {
                for card in &cards {
                    if facts::load(ctx.tx, card.principal())?.is_none() {
                        card.begun(ctx.now)?;
                    }
                }
                Ok(cards)
            })
            .await?;
        self.meet(cards).await
    }

    async fn fetch_cards<B: BlobTransport>(
        &self,
        space: SpaceId,
        place: StoredIntroductions,
        blobs: &B,
    ) -> Result<Vec<IdentityCard>> {
        if place.size > MAX_STORED {
            return Err(TOO_LARGE.into());
        }
        let sealed = rtk_crypto::SealedAttachment {
            key: rtk_crypto::AttachmentKey::from_bytes(*place.key),
            ciphertext_hash: place.hash,
        };
        let cards = self
            .fetch_sealed(space, None, &sealed, place.size, blobs)
            .await?;
        Ok(rtk_codec::from_slice_with_limits(
            &cards,
            rtk_codec::Limits {
                max_size: cards.len(),
                max_depth: 64,
                max_seq_len: 1 << 16,
            },
        )?)
    }

    /// Take the cards of members, and say whose they are and which active devices they show.
    async fn meet(&self, cards: Vec<IdentityCard>) -> Result<Vec<(PrincipalId, Vec<DeviceId>)>> {
        self.run_changed(move |ctx| {
            let mut met = Vec::new();
            for card in cards {
                let set = card
                    .facts
                    .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust);
                if let Ok(set) = crate::receive::verdict(set)? {
                    met.push((card.principal(), set.active_devices().collect()));
                }
                card.take_member(ctx)?;
            }
            Ok(met)
        })
        .await
    }
}
