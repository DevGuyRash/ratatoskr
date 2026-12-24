//! Introductions to a principal this one shares no space with, and invitations to a group space
//! (PRD §4.3, §12.9, §6.11; spec 10 §2.16): the invitation travels through the broker, sealed to
//! the recipient's current devices, and is answered there by the consent its controller gave:
//! beforehand by a rule, or in a ceremony over what waits in its airlock. The join-consent goes
//! back the same way, and the Welcome after it.
//!
//! Each device publishes an [`IntroductionCard`]: an encryption key its certified device key
//! signs, with the principal's authenticated facts. The sender encrypts only to the devices whose
//! certificates a fresh, witnessed KT lookup of the recipient holds. Every step carries its
//! author's card, so each side can authenticate and answer the other without having met it.
//!
//! An exchange has a random name, and everything both sides decide is bound to its exact
//! invitation: a space can invite many principals, and two members the same one at once.
//!
//! The database owns the progress of both sides: [`Endpoint::drive_introductions`] takes each
//! exchange's next steps and may be called again after any interruption.
use crate::endpoint::Ctx;
use crate::facts;
use crate::identity_card::{self, IdentityCard};
use crate::permission;
use crate::receive::verdict;
use crate::space::{self, InvitationDigest, PendingAdmission};
use crate::{BrokerClient, Endpoint, Invitation, JoinDecision, JoinHandoff, Result, SdkError};
use rtk_broker::wire::{
    Accepted, AcrossRequest, IntroductionAcross, IntroductionCardPublish, IntroductionCardRead,
    IntroductionCards, IntroductionContent, IntroductionList, IntroductionRead, IntroductionStep,
    IntroductionSubmit, IntroductionSummary, Introductions,
};
use rtk_crypto::{
    AeadKey, AeadNonce, HpkeEnvelope, KeyClass, StatementClass, X25519Public, X25519Secret,
};
use rtk_proto::{Signed, Statement};
use rtk_types::{
    DeviceId, DurationMs, HasOutcome, IntroductionId, OrgId, Outcome, PrincipalId, Seq, SpaceId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use zeroize::Zeroizing;

const KEY: &str = "rtk-sdk.introduction";
/// This device's signed introduction key.
const OWN_KEY: &[u8] = b"introduction-key";
/// The digest of the card the broker holds for this device, and when it was published.
const PUBLISHED: &[u8] = b"introduction-card-published";
const SENT: &str = "introduction-sent";
const RECEIVED: &str = "introduction-received";
const INFO: &[u8] = b"ratatoskr.introduction";
const WAIT: Duration = Duration::from_secs(10);
/// How long a join-consent must still stand for the sender to admit it.
const CONSENT_LEFT: DurationMs = DurationMs::from_mins(10);
/// How often an unchanged card is published again.
const REPUBLISH: DurationMs = DurationMs::from_days(1);

/// A device's introduction encryption key, certified by its device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionKey {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub key: X25519Public,
    pub issued_at: Timestamp,
}
impl Statement for IntroductionKey {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.introduction-key", KeyClass::Device)
    }
}

/// What a stranger needs to authenticate a device and encrypt to it. Nothing in it is trusted as
/// given: the principal's card proves itself, and the key verifies under a device it certifies.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct IntroductionCard {
    key: Signed<IntroductionKey>,
    principal: IdentityCard,
}

#[derive(Serialize, Deserialize)]
struct Step {
    card: IntroductionCard,
    handoff: JoinHandoff,
}
/// A step sealed once under a fresh key, which is sealed to each receiving device.
#[derive(Serialize, Deserialize)]
struct SealedStep {
    shares: BTreeMap<DeviceId, HpkeEnvelope>,
    nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

/// Where an introduction or invitation this principal sent stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntroductionStatus {
    /// It waits: for the recipient, or for its controller. Nothing tells the two apart.
    Pending,
    /// The recipient is in the space.
    Accepted,
    /// It ended with this outcome.
    Ended(Outcome),
}
/// An introduction or invitation this principal sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentIntroduction {
    pub space: SpaceId,
    pub recipient: PrincipalId,
    pub until: Timestamp,
    pub status: IntroductionStatus,
    /// Whether the recipient's broker has it. Until then nobody was asked.
    pub submitted: bool,
    /// Who ended it through the space, if somebody did.
    pub ended_by: Option<PrincipalId>,
    /// The recipient was added before and nothing was heard of it since: unless something is, its
    /// device is removed before it is asked again.
    pub replaces: bool,
    /// A device of the recipient was added, did not join and is a member still. It is removed once
    /// this device can and may; whoever administers the space can do it by hand.
    pub stays: bool,
}

/// Where an invitation that was withdrawn ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Withdrawn {
    /// At this device, and no other one's is heard about it.
    Here,
    /// At every device that may have sent one, once the space's sequencer has the word.
    OnItsWay,
}

/// What this device sent one principal about one space.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sent {
    /// The exchange under way. One that is asked again gets another.
    id: IntroductionId,
    space: SpaceId,
    recipient: PrincipalId,
    until: Timestamp,
    /// The invitation the recipient's answer has to be to.
    invitation: InvitationDigest,
    note: Option<String>,
    /// The recipient is in the space; what goes on is for its other devices. Of this device's own
    /// person it says that this brought in another device.
    joined: bool,
    phase: Phase,
    /// Who ended it through the space.
    #[serde(default)]
    ended_by: Option<PrincipalId>,
    /// The admission this device made in this exchange.
    #[serde(default)]
    admitted: Option<Admitted>,
}
/// How one admission of a device is told from what happened to that device before and since.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Admitted {
    /// The position of the commit, once the broker took it.
    at: Option<Seq>,
    /// How much the device had sent in the space before.
    spoken: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Phase {
    /// Seal the invitation to the recipient's current devices.
    Seal(Box<Signed<Invitation>>),
    /// Submit these exact bytes.
    Submit(ByteBuf),
    /// Wait for the answer.
    Answer,
    /// Wait for the admission commit, then seal its Welcome to this device.
    Commit {
        pending: PendingAdmission,
        device: DeviceId,
        key: X25519Public,
        /// The digest of the answer that was admitted.
        answer: [u8; 32],
    },
    /// Hand over the Welcome.
    Welcome {
        device: DeviceId,
        answer: [u8; 32],
        sealed: ByteBuf,
    },
    /// The device is a member. It says when it took the Welcome, or that it refused it.
    Joining {
        device: DeviceId,
        answer: [u8; 32],
    },
    /// The window closed without a word from the device that was admitted. It may never have got its
    /// Welcome, which nobody can hand it any more: inviting it again starts with its removal.
    Unheard(DeviceId),
    /// Remove a device that was admitted and did not join, because it refused its Welcome or never
    /// got it, and go on with what follows. Only its absence from the space ends this step: whatever
    /// refuses the removal, it is tried again.
    Remove(DeviceId, Next),
    /// End the exchange at the broker.
    Close(Next),
    Done(IntroductionStatus),
}
/// What follows once an exchange is over.
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Next {
    Report(IntroductionStatus),
    /// It was withdrawn.
    Forget,
    /// Invite again, to what the space is now.
    Again,
}
impl Sent {
    fn new(ctx: &mut Ctx<'_>, invitation: Signed<Invitation>, joined: bool) -> Result<Self> {
        let statement = &invitation.statement;
        Ok(Self {
            id: IntroductionId::from_bytes(ctx.random()),
            space: statement.space,
            recipient: statement.invitee,
            until: statement.expires,
            invitation: space::invitation_digest(&invitation)?,
            note: statement.note.clone(),
            joined,
            phase: Phase::Seal(Box::new(invitation)),
            ended_by: None,
            admitted: None,
        })
    }
    fn at(self, phase: Phase) -> Self {
        Self { phase, ..self }
    }
    /// The end this exchange comes to with `outcome`.
    fn ended(&self, outcome: Outcome) -> IntroductionStatus {
        if self.joined {
            IntroductionStatus::Accepted
        } else {
            IntroductionStatus::Ended(outcome)
        }
    }
    /// What its sender is told; `None` once it withdrew it. Whether the recipient is in the space
    /// its roster says, where this device has it. `stays` says whether the device to remove is in it
    /// still.
    fn status(&self, ctx: &mut Ctx<'_>, stays: bool) -> Result<Option<IntroductionStatus>> {
        let (space, recipient) = (self.space, self.recipient);
        let own = recipient == ctx.principal()?;
        match &self.phase {
            Phase::Close(Next::Forget) => return Ok(None),
            Phase::Remove(_, Next::Forget) => {
                let ended = IntroductionStatus::Ended(Outcome::NotAdmitted);
                return Ok(stays.then_some(ended));
            }
            Phase::Done(status @ IntroductionStatus::Ended(_))
            | Phase::Close(Next::Report(status @ IntroductionStatus::Ended(_)))
            | Phase::Remove(_, Next::Report(status)) => return Ok(Some(status.clone())),
            // This person is in the space through this device: another one is in once it says so.
            Phase::Commit { .. } | Phase::Welcome { .. } | Phase::Joining { .. }
                if own && !self.joined =>
            {
                return Ok(Some(IntroductionStatus::Pending));
            }
            _ => {}
        }
        let came = self.joined
            || matches!(
                self.phase,
                Phase::Done(_)
                    | Phase::Close(Next::Report(_))
                    | Phase::Joining { .. }
                    | Phase::Unheard(_)
            );
        let replaced = matches!(self.phase, Phase::Remove(..));
        Ok(Some(
            if ((own || !is_member(ctx, space)?) && came)
                || (!own && !replaced && !members_of(ctx, space, recipient)?.is_empty())
            {
                IntroductionStatus::Accepted
            } else if permission::is_open(ctx, space, recipient, &self.invitation)? {
                IntroductionStatus::Pending
            } else {
                IntroductionStatus::Ended(Outcome::NotAdmitted)
            },
        ))
    }
    /// Whether the device to remove is in the space still.
    fn stays(&self, ctx: &mut Ctx<'_>) -> Result<bool> {
        match self.phase {
            Phase::Remove(device, _) => self.never_joined(ctx, device),
            _ => Ok(false),
        }
    }
    /// Whether `device` is a member by the admission of this exchange alone and was never heard
    /// from since. One that was taken out and let in again joined by somebody else's.
    fn never_joined(&self, ctx: &mut Ctx<'_>, device: DeviceId) -> Result<bool> {
        let space = self.space;
        if !is_member(ctx, space)? || !members_of(ctx, space, self.recipient)?.contains(&device) {
            return Ok(false);
        }
        // An exchange from before a version that keeps this has only the device to go by.
        let since = crate::acknowledgment::member_since(ctx.tx, space, device)?;
        let by_this = self
            .admitted
            .and_then(|admitted| admitted.at)
            .is_none_or(|at| since == Some(at));
        let before = self.admitted.map_or(0, |admitted| admitted.spoken);
        Ok(by_this && spoken(ctx, space, device)? <= before)
    }
    fn open(&self) -> bool {
        !matches!(self.phase, Phase::Done(_) | Phase::Unheard(_))
    }
    /// Whether nothing the recipient answered in this exchange lets it in any more. An exchange
    /// that goes on with another invitation keeps the yes for that one.
    fn over(&self) -> bool {
        matches!(
            self.phase,
            Phase::Done(_)
                | Phase::Unheard(_)
                | Phase::Close(Next::Report(_) | Next::Forget)
                | Phase::Remove(_, Next::Report(_) | Next::Forget)
        )
    }
    /// Whether the step may outlive the invitation: the recipient's device is being admitted, or
    /// another invitation follows.
    fn admitting(&self) -> bool {
        matches!(
            self.phase,
            Phase::Commit { .. }
                | Phase::Welcome { .. }
                | Phase::Unheard(_)
                | Phase::Remove(..)
                | Phase::Close(Next::Again)
        )
    }
}

/// What this device answers, and whom: the key is the inviting device's, which alone can admit
/// the answer.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Asked {
    space: SpaceId,
    invitation: InvitationDigest,
    device: DeviceId,
    key: X25519Public,
}
/// Where an introduction this principal received stands here.
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Received {
    /// In the airlock, or decided there since.
    Held(Asked),
    /// This device's exact answer, on its way. It is kept before it is sent: an answer the broker
    /// holds is then never taken for another device's, however its reply was lost.
    Answering(Asked, ByteBuf),
    /// This device sent its join offer.
    Answered(Asked),
    /// This device's exact refusal of the Welcome, on its way: until it arrives, nothing else is
    /// said that could be taken for a join.
    Refusing(ByteBuf),
    Done,
}

fn own_card(ctx: &mut Ctx<'_>) -> Result<IntroductionCard> {
    let principal = ctx.principal()?;
    let secret = match ctx.inner.keystore.agreement_key(KEY)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(ctx.rng);
            ctx.inner.keystore.put_agreement_key(KEY, &key)?;
            key
        }
    };
    let signer = ctx.inner.keys().verifying_key();
    let held: Option<Signed<IntroductionKey>> =
        ctx.tx.get(crate::store::kind::SINGLETON, OWN_KEY)?;
    let key = match held {
        // A rotated device key signs the encryption key again (§4.5).
        Some(held) if held.statement.key == secret.public_key() && held.verify(&signer).is_ok() => {
            held
        }
        _ => {
            let signed = Signed::sign(
                IntroductionKey {
                    principal,
                    device: ctx.inner.device,
                    key: secret.public_key(),
                    issued_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?;
            ctx.tx
                .put(crate::store::kind::SINGLETON, OWN_KEY, &signed)?;
            signed
        }
    };
    Ok(IntroductionCard {
        key,
        principal: IdentityCard::own(ctx)?,
    })
}

/// Authenticate a card of `principal` and keep what it proves; returns the device's key.
fn accept_card(
    ctx: &mut Ctx<'_>,
    card: IntroductionCard,
    principal: PrincipalId,
) -> Result<(DeviceId, X25519Public)> {
    let key = &card.key.statement;
    if card.principal.principal() != principal || key.principal != principal {
        return Err(Outcome::NotAdmitted.into());
    }
    card.principal.learn(ctx)?;
    card.key.verify(&facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        principal,
        key.device,
    )?)?;
    crate::receive::retry_waiting(ctx)?;
    Ok((key.device, key.key))
}

/// Whether KT holds `device` in `principal`'s device set at a fresh witnessed head.
fn current_device(ctx: &Ctx<'_>, principal: PrincipalId, device: DeviceId) -> Result<bool> {
    let Some(facts) = facts::load(ctx.tx, principal)? else {
        return Ok(false);
    };
    let trust = &ctx.inner.trust;
    let org = facts.credential.statement.org;
    let log = match verdict(crate::partner::log_of(ctx.tx, trust, org))? {
        Ok(log) => log,
        Err(_) => return Ok(false),
    };
    Ok(verdict(facts.kt_evidence(
        ctx.tx,
        device,
        &log.kt,
        trust,
        ctx.now,
        rtk_types::defaults::KT_MAX_STALENESS,
    ))?
    .is_ok())
}

fn aad(id: IntroductionId, from: PrincipalId, to: PrincipalId) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(id, from, to))?)
}

fn seal(
    ctx: &mut Ctx<'_>,
    id: IntroductionId,
    to: PrincipalId,
    devices: &BTreeMap<DeviceId, X25519Public>,
    handoff: JoinHandoff,
) -> Result<ByteBuf> {
    let step = Step {
        card: own_card(ctx)?,
        handoff,
    };
    let aad = aad(id, ctx.principal()?, to)?;
    let key = AeadKey::generate(ctx.rng);
    let nonce = AeadNonce::random(ctx.rng);
    let mut shares = BTreeMap::new();
    for (device, public) in devices {
        shares.insert(
            *device,
            rtk_crypto::hpke_seal(public, INFO, &aad, key.expose_secret())?,
        );
    }
    let sealed = SealedStep {
        shares,
        nonce: nonce.0,
        body: key.seal(&nonce, &aad, &rtk_codec::to_vec(&step)?)?,
    };
    Ok(ByteBuf::from(rtk_codec::to_vec(&sealed)?))
}

/// Open a step `from` sealed to this device, and authenticate who sealed it.
fn open(
    ctx: &mut Ctx<'_>,
    id: IntroductionId,
    from: PrincipalId,
    bytes: &[u8],
    shown: Option<facts::KtProof>,
) -> Result<(DeviceId, X25519Public, JoinHandoff)> {
    let sealed: SealedStep = rtk_codec::from_slice(bytes)?;
    let Some(share) = sealed.shares.get(&ctx.inner.device) else {
        // Another device of this principal opens it, or nobody ever will.
        let mut other = false;
        for device in sealed.shares.keys() {
            other |= facts::principal_of(ctx.tx, *device)? == Some(ctx.principal()?);
        }
        return Err(if other {
            Outcome::NotVisible
        } else {
            Outcome::Malformed
        }
        .into());
    };
    let secret = ctx
        .inner
        .keystore
        .agreement_key(KEY)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    let aad = aad(id, from, ctx.principal()?)?;
    let key = rtk_crypto::hpke_open(&secret, INFO, &aad, share)?;
    let key = AeadKey::from_bytes(Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
    ));
    let bytes = key.open(&AeadNonce(sealed.nonce), &aad, &sealed.body)?;
    let mut step: Step = rtk_codec::from_slice(&bytes)?;
    if let Some(proof) = shown {
        step.card.principal.shown_by(proof);
    }
    let (device, key) = accept_card(ctx, step.card, from)?;
    Ok((device, key, step.handoff))
}

fn sent_key(space: SpaceId, recipient: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), recipient.as_bytes()].concat()
}
/// Whether an introduction to `space` admits its recipient with `commit`, and so sees to it itself.
pub(crate) fn admits_with(ctx: &Ctx<'_>, space: SpaceId, commit: crate::OutboxId) -> Result<bool> {
    let sent = ctx.tx.scan::<Sent>(SENT, space.as_bytes())?;
    Ok(sent.iter().any(
        |(_, sent)| matches!(&sent.phase, Phase::Commit { pending, .. } if pending.commit == commit),
    ))
}
/// Keep where an exchange stands. One that is over lets nobody in any more.
fn put_sent(ctx: &Ctx<'_>, sent: &Sent) -> Result<()> {
    if sent.over() {
        let given = permission::Which::Invitation(sent.recipient, &sent.invitation);
        permission::end(ctx, sent.space, given)?;
    }
    ctx.tx
        .put(SENT, &sent_key(sent.space, sent.recipient), sent)
}
/// Whether an introduction or invitation that this device received is still being carried for
/// `invitation`.
pub(crate) fn carries(ctx: &Ctx<'_>, invitation: &InvitationDigest) -> Result<bool> {
    let received = ctx.tx.scan::<Received>(RECEIVED, &[])?;
    Ok(received.iter().any(|(_, state)| match state {
        Received::Held(asked) | Received::Answering(asked, _) | Received::Answered(asked) => {
            asked.invitation == *invitation
        }
        Received::Refusing(_) | Received::Done => false,
    }))
}
/// `by` ended the invitation this device sent `person`: whoever sent it reads by whom.
pub(crate) fn note_ended(
    ctx: &Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    by: PrincipalId,
) -> Result<()> {
    let key = sent_key(space, person);
    if let Some(sent) = ctx.tx.get::<Sent>(SENT, &key)?
        && permission::is_open(ctx, space, person, &sent.invitation)?
    {
        let ended_by = Some(by);
        ctx.tx.put(SENT, &key, &Sent { ended_by, ..sent })?;
    }
    Ok(())
}
fn put_received(ctx: &Ctx<'_>, id: IntroductionId, state: &Received) -> Result<()> {
    ctx.tx.put(RECEIVED, id.as_bytes(), state)
}
/// Seal this device's answer and keep it before it is sent.
fn answer(
    ctx: &mut Ctx<'_>,
    id: IntroductionId,
    to: PrincipalId,
    asked: Asked,
    offer: crate::JoinOffer,
) -> Result<ByteBuf> {
    let devices = [(asked.device, asked.key)].into();
    let sealed = seal(ctx, id, to, &devices, JoinHandoff::Offer(offer))?;
    put_received(ctx, id, &Received::Answering(asked, sealed.clone()))?;
    Ok(sealed)
}
/// Whether this device is a member of `space`.
fn is_member(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(space::find(ctx.tx, space)?.is_some_and(|record| {
        !matches!(
            record.state,
            crate::SpaceState::Rejoining | crate::SpaceState::Removed
        )
    }))
}
/// Whether `space` was closed, so that nothing happens there any more.
fn is_closed(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(space::find(ctx.tx, space)?.is_some_and(|record| record.state == crate::SpaceState::Closed))
}
/// This device's person invites again while an exchange with an invitation that ended still has steps
/// to take. The yes counts from now, and goes with that exchange until the next one carries it.
/// `None` where nothing is left of it.
fn invited_anew(ctx: &mut Ctx<'_>, sent: Sent, note: Option<String>) -> Result<Option<Sent>> {
    let (space, recipient) = (sent.space, sent.recipient);
    let members = members_of(ctx, space, recipient)?;
    let device = match sent.phase {
        Phase::Commit { device, .. }
        | Phase::Welcome { device, .. }
        | Phase::Joining { device, .. }
        | Phase::Unheard(device)
        | Phase::Remove(device, _) => Some(device),
        _ => None,
    };
    let inside = device.filter(|device| members.contains(device));
    let unheard = matches!(sent.phase, Phase::Unheard(_) | Phase::Remove(..));
    let silent = match inside {
        Some(device) if unheard => sent.never_joined(ctx, device)?,
        _ => false,
    };
    let (invitation, phase) = match inside {
        // It never joined, so it is taken out first.
        Some(device) if silent => (
            space::invite(ctx, space, recipient, note.clone())?,
            Phase::Remove(device, Next::Again),
        ),
        _ if matches!(sent.phase, Phase::Unheard(_)) => return Ok(None),
        // It is in, and may still be joining: its other devices are asked after that.
        Some(_) if !unheard => (
            space::invite(ctx, space, recipient, note.clone())?,
            sent.phase.clone(),
        ),
        _ => (
            space::invite(ctx, space, recipient, note.clone())?,
            Phase::Close(Next::Again),
        ),
    };
    let replaced = match phase {
        Phase::Remove(device, _) => Some(device),
        _ => None,
    };
    let joined = if recipient == ctx.principal()? {
        sent.joined
    } else {
        members.iter().any(|member| Some(*member) != replaced)
    };
    Ok(Some(Sent {
        id: sent.id,
        space,
        recipient,
        until: invitation.statement.expires,
        invitation: space::invitation_digest(&invitation)?,
        note,
        joined,
        phase,
        ended_by: None,
        admitted: sent.admitted,
    }))
}
/// The devices of `principal` in `space`, where this device is a member.
fn members_of(ctx: &mut Ctx<'_>, space: SpaceId, principal: PrincipalId) -> Result<Vec<DeviceId>> {
    if space::find(ctx.tx, space)?.is_none() {
        return Ok(Vec::new());
    }
    Ok(space::roster(ctx, space)?
        .into_iter()
        .filter(|member| member.principal == principal)
        .map(|member| member.device)
        .collect())
}

/// Whether an invitation may bring `device` of `principal` into `space`. A note-to-self is closed to
/// a device whose recovery met an objection (§4.6), although it is the owner's.
fn may_enter(
    ctx: &Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<bool> {
    let solo = space::find(ctx.tx, space)?
        .is_some_and(|record| matches!(record.group.membership, rtk_mls::MembershipLock::Solo(_)));
    Ok(!solo || !crate::identity_journal::withholds_high_risk(ctx, principal, device)?)
}

/// How much `device` has sent in `space`, which only a device that joined can.
fn spoken(ctx: &Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<u64> {
    Ok(crate::chain::load(ctx.tx, space, device)?.map_or(0, |chain| chain.position))
}

/// Whether a step that failed may succeed later: the broker is away or busy, a fact this endpoint
/// needs is not here yet, or its own storage failed.
fn waits(error: &SdkError) -> bool {
    !crate::receive::item_error(error)
        || matches!(
            error.outcome(),
            Outcome::TimedOut
                | Outcome::TargetUnavailable
                | Outcome::Overloaded
                | Outcome::DurablyQueued
                | Outcome::PolicyInputStale
                | Outcome::CasConflict
                | Outcome::OutcomeUnknown { .. }
        )
}

impl Endpoint {
    /// The partner whose broker takes introductions to `principal`; `None` for this endpoint's own,
    /// as for somebody it knows nothing of.
    async fn homed_at(&self, principal: PrincipalId) -> Result<Option<OrgId>> {
        self.run(move |ctx| {
            Ok(match facts::load(ctx.tx, principal)? {
                Some(facts) => {
                    let org = facts.credential.statement.org;
                    crate::partner::find(ctx.tx, org)?.map(|_| org)
                }
                None => None,
            })
        })
        .await
    }

    /// Introduce this principal to the invitee of a direct-space `invitation` it just proposed
    /// (§12.9): from here [`drive_introductions`](Self::drive_introductions) seals it to the
    /// invitee's devices, waits for its controller, and opens the space with what it answers.
    pub async fn introduce(&self, invitation: Signed<Invitation>) -> Result<()> {
        self.run_changed(move |ctx| {
            let statement = &invitation.statement;
            if statement.inviter_device != ctx.inner.device
                || !ctx.tx.exists(
                    crate::store::kind::DIRECT_PROPOSAL,
                    statement.space.as_bytes(),
                )?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let key = sent_key(statement.space, statement.invitee);
            if ctx.tx.exists(SENT, &key)? {
                return Err(Outcome::CasConflict.into());
            }
            room_to_send(ctx)?;
            let sent = Sent::new(ctx, invitation, false)?;
            put_sent(ctx, &sent)
        })
        .await
    }

    /// The introduction to `peer` that still waits, with the proposal its invitation was shown
    /// as, if there is one: asking for the same conversation again starts no second one.
    pub async fn waiting_introduction(
        &self,
        peer: PrincipalId,
    ) -> Result<Option<(SpaceId, rtk_types::ProposalId)>> {
        let sent = self.sent_introductions().await?;
        let waiting = sent
            .into_iter()
            .filter(|sent| sent.recipient == peer && sent.status == IntroductionStatus::Pending)
            .map(|sent| sent.space)
            .collect::<Vec<_>>();
        self.run(move |ctx| {
            let kept = ctx
                .tx
                .scan::<rtk_proto::Proposal>(crate::store::kind::PROPOSAL, &[])?;
            for (_, kept) in kept {
                let Some(proposal) = crate::ceremony::pending(ctx.tx, kept.id)? else {
                    continue;
                };
                if let crate::TypedDecision::OutgoingInvitation { invitation } =
                    crate::ceremony::decision(&proposal)?
                    && matches!(
                        invitation.statement.group.membership,
                        rtk_mls::MembershipLock::Pair(..)
                    )
                    && waiting.contains(&invitation.statement.space)
                {
                    return Ok(Some((invitation.statement.space, proposal.id)));
                }
            }
            Ok(None)
        })
        .await
    }

    /// Invite `invitee` to the group `space` (§4.3). From here
    /// [`drive_introductions`](Self::drive_introductions) carries the invitation to its devices,
    /// waits for its consent, and admits what it answers. An invitation that is still open is not
    /// sent twice, and inviting a member brings in its devices that are not in the space yet: this
    /// principal's own as well.
    pub async fn invite_member(
        &self,
        space: SpaceId,
        invitee: PrincipalId,
        note: Option<String>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let held = ctx.tx.get::<Sent>(SENT, &sent_key(space, invitee))?;
            if let Some(sent) = held
                && !matches!(sent.phase, Phase::Done(_))
            {
                // It stands. What it lets the invitee do is what it is asked for again here.
                if permission::is_open(ctx, space, invitee, &sent.invitation)? {
                    return Ok(());
                }
                if let Some(anew) = invited_anew(ctx, sent, note.clone())? {
                    return put_sent(ctx, &anew);
                }
            }
            let invitation = space::invite(ctx, space, invitee, note)?;
            room_to_send(ctx)?;
            // An invitation to oneself is for a device that is not in the space yet.
            let joined =
                invitee != ctx.principal()? && !members_of(ctx, space, invitee)?.is_empty();
            let sent = Sent::new(ctx, invitation, joined)?;
            put_sent(ctx, &sent)
        })
        .await
    }

    /// The principal behind a handle (§13.9), also of somebody this endpoint never met: the log
    /// says whose the handle is, and the principal's own card brings the credential under which its
    /// org vouches for the name. `target-unavailable` for a handle that leads nowhere.
    pub async fn resolve_handle(
        &self,
        client: &BrokerClient,
        kt: &crate::KtSource,
        handle: String,
    ) -> Result<PrincipalId> {
        match self.resolve_known_handle(handle.clone()).await {
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::TargetUnavailable | Outcome::PolicyInputStale
                ) => {}
            known => return known,
        }
        let name = rtk_identity::normalize_handle(&handle)?.as_str();
        let nowhere = |error: SdkError| match error.outcome() {
            Outcome::NotFound => SdkError::Outcome(Outcome::TargetUnavailable),
            _ => error,
        };
        let domain = rtk_identity::normalize_handle(&handle)?.org;
        // A partner's names are in the partner's own log, and its people take introductions at its
        // broker (§13.9, §18.1).
        let partner = self.partner_of_domain(domain).await?;
        let (org, kt) = match partner {
            Some((org, source)) => (Some(org), source),
            None => (None, kt.clone()),
        };
        let request = rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Handle(name))?;
        let proof = crate::transparency::look_up(&kt.network, &kt.broker, request)
            .await?
            .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?;
        let principal = proof.lookup.entry.principal;
        let cards = cards_at(client, org, principal).await.map_err(nowhere)?;
        let mut facts = self
            .run_changed(move |ctx| {
                for (_, card) in cards.cards {
                    let card = rtk_codec::from_slice::<IntroductionCard>(&card)?;
                    if verdict(accept_card(ctx, card, principal))?.is_ok() {
                        break;
                    }
                }
                facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::TargetUnavailable))
            })
            .await?;
        facts.kt.push(proof);
        self.record_principal(facts).await?;
        self.resolve_known_handle(handle).await
    }

    /// Withdraw what this device sent `recipient` about `space`: nothing it answers from now on is
    /// admitted. `cas-conflict` once its admission is under way.
    /// What this principal's other devices sent them ends with it, and with `space:admin` what
    /// anybody did, as soon as that is sequenced.
    pub async fn withdraw_invitation(
        &self,
        space: SpaceId,
        recipient: PrincipalId,
    ) -> Result<Withdrawn> {
        self.run_changed(move |ctx| {
            let sent = ctx
                .tx
                .get::<Sent>(SENT, &sent_key(space, recipient))?
                .filter(|sent| {
                    let forgotten = matches!(
                        sent.phase,
                        Phase::Close(Next::Forget) | Phase::Remove(_, Next::Forget)
                    );
                    sent.open() && !forgotten
                });
            let Some(sent) = sent else {
                // Another device may have invited them.
                if !is_member(ctx, space)? {
                    return Err(Outcome::NotFound.into());
                }
                permission::end_elsewhere(ctx, space, recipient)?;
                return Ok(Withdrawn::OnItsWay);
            };
            let phase = match sent.phase {
                Phase::Seal(_) | Phase::Submit(_) | Phase::Answer | Phase::Close(_) => {
                    Phase::Close(Next::Forget)
                }
                // The device that never joined goes, and nobody is asked after that.
                Phase::Remove(device, _) => Phase::Remove(device, Next::Forget),
                _ => return Err(Outcome::CasConflict.into()),
            };
            ctx.tx
                .delete(crate::store::kind::DIRECT_PROPOSAL, space.as_bytes())?;
            put_sent(ctx, &sent.at(phase))?;
            // Others may have invited them too, and whoever may end that means all of it.
            if !space::find(ctx.tx, space)?.is_some_and(|record| record.is_operational()) {
                return Ok(Withdrawn::Here);
            }
            match permission::end_elsewhere(ctx, space, recipient) {
                Ok(()) => Ok(Withdrawn::OnItsWay),
                Err(error) if error.outcome() == Outcome::NotFound => Ok(Withdrawn::Here),
                Err(error) => Err(error),
            }
        })
        .await
    }

    /// The introductions and invitations this device sent, until their window lapses and whoever
    /// they brought into the space without joining it is out.
    pub async fn sent_introductions(&self) -> Result<Vec<SentIntroduction>> {
        let read = self.read_to_end().clone();
        self.run(move |ctx| {
            let mut items = Vec::new();
            for (_, sent) in ctx.tx.scan::<Sent>(SENT, &[])? {
                // Before this device has read the space, it may have joined and written unheard.
                let stays = read.contains(&sent.space) && sent.stays(ctx)?;
                if (sent.until > ctx.now || stays)
                    && let Some(status) = sent.status(ctx, stays)?
                {
                    items.push(SentIntroduction {
                        space: sent.space,
                        recipient: sent.recipient,
                        until: sent.until,
                        ended_by: sent
                            .ended_by
                            .filter(|_| matches!(status, IntroductionStatus::Ended(_))),
                        status,
                        submitted: !matches!(sent.phase, Phase::Seal(_) | Phase::Submit(_)),
                        replaces: matches!(sent.phase, Phase::Remove(_, Next::Again)),
                        stays,
                    });
                }
            }
            items.sort_by_key(|item| item.until);
            Ok(items)
        })
        .await
    }

    /// Take every introduction as far as it goes now: publish this device's card, read what other
    /// principals sent this one, and advance what this one sent. `kt` refreshes a recipient's
    /// lookup when its own card holds no fresh one. One exchange's fault never stops the others;
    /// the first fault is returned after the pass.
    pub async fn drive_introductions(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
    ) -> Result<()> {
        let mut failure = None;
        // A stranger believes a card only for the log's proof of the devices in it.
        if let Some(kt) = kt
            && let Err(error) = self.refresh_own_lookup(kt).await
        {
            failure = Some(error);
        }
        // Whoever receives a card that the log does not show yet refuses it for good, and what it
        // came with. Everything of this pass carries this endpoint's card, so all of it waits.
        if kt.is_some() && !self.run(|ctx| IdentityCard::own_in_log(ctx)).await? {
            return Err(failure.unwrap_or(Outcome::PolicyInputStale.into()));
        }
        self.publish_introduction_card(client).await?;
        let listed: Introductions = client.request(&IntroductionList {}, WAIT).await?;
        // What the broker lists no more has lapsed there.
        let kept: BTreeSet<IntroductionId> = listed.introductions.iter().map(|s| s.id).collect();
        self.run(move |ctx| {
            for (key, _) in ctx.tx.scan::<Received>(RECEIVED, &[])? {
                let id = IntroductionId::from_bytes(crate::store::exact(&key, "introduction key")?);
                if !kept.contains(&id) {
                    ctx.tx.delete(RECEIVED, &key)?;
                }
            }
            Ok(())
        })
        .await?;
        for summary in listed.introductions {
            if let Err(error) = self.receive_introduction(client, kt, summary).await {
                if !waits(&error)
                    && let Err(error) = self
                        .drop_introduction(client, summary, error.outcome() == Outcome::Malformed)
                        .await
                {
                    failure.get_or_insert(error);
                }
                failure.get_or_insert(error);
            }
        }
        let sent = self
            .run(|ctx| {
                let mut open = Vec::new();
                for (key, sent) in ctx.tx.scan::<Sent>(SENT, &[])? {
                    if sent.until <= ctx.now
                        && let Phase::Joining { device, .. } = sent.phase
                    {
                        put_sent(ctx, &sent.at(Phase::Unheard(device)))?;
                    } else if sent.until <= ctx.now && !sent.admitting() {
                        ctx.tx.delete(SENT, &key)?;
                        ctx.tx
                            .delete(crate::store::kind::DIRECT_PROPOSAL, sent.space.as_bytes())?;
                    } else if sent.open() {
                        open.push(sent);
                    }
                }
                Ok(open)
            })
            .await?;
        for sent in sent {
            let mut current = Some(sent);
            while let Some(sent) = current.take() {
                match self.advance_introduction(client, kt, sent.clone()).await {
                    Ok(next) => current = next.filter(Sent::open),
                    Err(error) => {
                        let over = sent.ended(error.outcome());
                        let ends = !waits(&error)
                            && !matches!(sent.phase, Phase::Close(_) | Phase::Remove(..));
                        failure.get_or_insert(error);
                        if ends {
                            let over = sent.at(Phase::Close(Next::Report(over)));
                            match self.settle_introduction(over).await {
                                Ok(next) => current = next.filter(Sent::open),
                                // Its admission may have been taken after all: it goes on as it is
                                // the next time, and keeps no other waiting.
                                Err(error) => {
                                    failure.get_or_insert(error);
                                }
                            }
                        }
                    }
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Whether the broker has this device's card, so that strangers can introduce themselves to it.
    pub async fn takes_introductions(&self) -> Result<bool> {
        self.run(|ctx| ctx.tx.exists(crate::store::kind::SINGLETON, PUBLISHED))
            .await
    }

    async fn publish_introduction_card(&self, client: &BrokerClient) -> Result<()> {
        let due = self
            .run(|ctx| {
                let card = rtk_codec::to_vec(&own_card(ctx)?)?;
                let digest = rtk_crypto::sha256(&card);
                let published: Option<([u8; 32], Timestamp)> =
                    ctx.tx.get(crate::store::kind::SINGLETON, PUBLISHED)?;
                Ok(published
                    .is_none_or(|(held, at)| {
                        held != digest || ctx.now.saturating_since(at) >= REPUBLISH
                    })
                    .then_some((card, digest)))
            })
            .await?;
        let Some((card, digest)) = due else {
            return Ok(());
        };
        let _: Accepted = client
            .request(&IntroductionCardPublish { card }, WAIT)
            .await?;
        self.run(move |ctx| {
            ctx.tx
                .put(crate::store::kind::SINGLETON, PUBLISHED, &(digest, ctx.now))
        })
        .await
    }

    /// Be done with an introduction this device cannot take. It ends at the broker too, and gives up
    /// its place there, where nobody could take it (`hopeless`), or no other device of this principal
    /// may: this one answered it, or was the only one asked. Otherwise another device may hold it
    /// for its controller, who has not decided.
    async fn drop_introduction(
        &self,
        client: &BrokerClient,
        summary: IntroductionSummary,
        hopeless: bool,
    ) -> Result<()> {
        let id = summary.id;
        tracing::info!(introduction = %id, "introduction dropped");
        let (me, answered) = self
            .run(move |ctx| {
                let state: Option<Received> = ctx.tx.get(RECEIVED, id.as_bytes())?;
                let answered = !matches!(state, None | Some(Received::Held(_) | Received::Done));
                Ok((ctx.principal()?, answered))
            })
            .await?;
        let alone = match read(client, None, me, id).await?.introduction {
            Some(bytes) => rtk_codec::from_slice::<SealedStep>(&bytes)
                .is_ok_and(|sealed| sealed.shares.keys().eq([&self.device()])),
            None => false,
        };
        if hopeless || answered || alone {
            submit(client, None, me, id, IntroductionStep::End).await?;
        }
        self.run_changed(move |ctx| {
            if let Some(Received::Held(asked)) = ctx.tx.get(RECEIVED, id.as_bytes())? {
                space::burn_invitation(ctx, asked.space, &asked.invitation)?;
            }
            put_received(ctx, id, &Received::Done)
        })
        .await
    }

    async fn receive_introduction(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        summary: IntroductionSummary,
    ) -> Result<()> {
        let IntroductionSummary { id, sender, .. } = summary;
        let (me, state) = self
            .run(move |ctx| {
                Ok((
                    ctx.principal()?,
                    ctx.tx.get::<Received>(RECEIVED, id.as_bytes())?,
                ))
            })
            .await?;
        let settle = async |state: Received| {
            self.run_changed(move |ctx| put_received(ctx, id, &state))
                .await
        };
        let submit = async |step| submit(client, None, me, id, step).await;
        let read = async || read(client, None, me, id).await;
        match state {
            Some(Received::Done) => Ok(()),
            // It was withdrawn or is over, or another device of this principal answered: this
            // device's copy leaves the airlock.
            None if summary.ended || summary.answered => settle(Received::Done).await,
            Some(Received::Held(asked)) if summary.ended || summary.answered => {
                self.run_changed(move |ctx| {
                    space::burn_invitation(ctx, asked.space, &asked.invitation)?;
                    put_received(ctx, id, &Received::Done)
                })
                .await
            }
            None => {
                let Some(bytes) = read().await?.introduction else {
                    return settle(Received::Done).await;
                };
                let sealed = bytes.clone();
                let opened = self
                    .run_changed(move |ctx| open(ctx, id, sender, &sealed, None))
                    .await;
                let (device, key, handoff) = match (opened, kt) {
                    // Its sender may have sent it before it knew that the log shows it. What the
                    // log says now decides, not how old the proof in the card is.
                    (Err(error), Some(kt)) if error.outcome() == Outcome::NotAdmitted => {
                        let asked = rtk_kt::LookupIdentifier::Principal(sender);
                        let asked = rtk_codec::to_vec(&asked)?;
                        let proof =
                            crate::transparency::fetch_proof_of(&kt.network, &kt.broker, asked)
                                .await?;
                        self.run_changed(move |ctx| open(ctx, id, sender, &bytes, Some(proof)))
                            .await?
                    }
                    (opened, _) => opened?,
                };
                let JoinHandoff::Invitation(invitation, cards) = handoff else {
                    return Err(Outcome::Malformed.into());
                };
                self.meet_inviter(kt, &invitation.statement, cards).await?;
                let decided = self
                    .run_changed(move |ctx| decide(ctx, id, sender, (device, key), invitation))
                    .await?;
                match decided {
                    Decided::Waits => Ok(()),
                    Decided::Offer(asked, answer) => {
                        submit(IntroductionStep::Answer(answer)).await?;
                        settle(Received::Answered(asked)).await
                    }
                    // Its sender learns that it ended, and no more.
                    Decided::Declined => {
                        submit(IntroductionStep::End).await?;
                        settle(Received::Done).await
                    }
                }
            }
            Some(Received::Answering(..)) if summary.ended => settle(Received::Done).await,
            Some(Received::Answering(asked, answer)) => {
                submit(IntroductionStep::Answer(answer)).await?;
                settle(Received::Answered(asked)).await
            }
            Some(Received::Answered(_) | Received::Refusing(_)) if summary.ended => {
                settle(Received::Done).await
            }
            Some(Received::Refusing(refusal)) => {
                submit(IntroductionStep::Refuse(refusal)).await?;
                settle(Received::Done).await
            }
            Some(Received::Answered(asked)) if summary.welcomed => {
                let Some(bytes) = read().await?.welcome else {
                    return settle(Received::Done).await;
                };
                let joined = async {
                    let (_, _, handoff) = self
                        .run_changed(move |ctx| open(ctx, id, sender, &bytes, None))
                        .await?;
                    let JoinHandoff::Welcome(welcome) = handoff else {
                        return Err(Outcome::Malformed.into());
                    };
                    if space::invitation_digest(&welcome.invitation)? != asked.invitation {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    self.meet_members(&welcome, client, kt).await?;
                    self.run_changed(move |ctx| {
                        // A Welcome accepted before this step was recorded is not accepted again.
                        if !is_member(ctx, asked.space)? {
                            space::accept_welcome(ctx, welcome)?;
                        }
                        Ok(())
                    })
                    .await
                }
                .await;
                match joined {
                    Ok(()) => submit(IntroductionStep::Joined).await?,
                    Err(error) if waits(&error) => return Err(error),
                    // The manifest no longer allows it, or it does not hold: it was discarded
                    // unprocessed, and the inviter is asked to remove this device (§4.3).
                    Err(error) => {
                        tracing::info!(introduction = %id, outcome = %error.outcome(), "Welcome refused");
                        let refusal = self
                            .run(move |ctx| {
                                let to = [(asked.device, asked.key)].into();
                                let refusal = seal(ctx, id, sender, &to, JoinHandoff::Declined)?;
                                put_received(ctx, id, &Received::Refusing(refusal.clone()))?;
                                Ok(refusal)
                            })
                            .await?;
                        submit(IntroductionStep::Refuse(refusal)).await?;
                    }
                }
                settle(Received::Done).await
            }
            Some(Received::Held(asked) | Received::Answered(asked)) => {
                let standing = self
                    .run_changed(move |ctx| stands(ctx, id, sender, asked))
                    .await?;
                match standing {
                    Decided::Waits => Ok(()),
                    Decided::Offer(asked, answer) => {
                        submit(IntroductionStep::Answer(answer)).await?;
                        settle(Received::Answered(asked)).await
                    }
                    // Declined, lapsed, or no longer allowed: its sender learns nothing more.
                    Decided::Declined => {
                        submit(IntroductionStep::End).await?;
                        settle(Received::Done).await
                    }
                }
            }
        }
    }

    /// Take the next step of what this device sent. Returns what it is now when that lets another
    /// step follow at once, and `None` while it waits for the other side.
    async fn advance_introduction(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        mut sent: Sent,
    ) -> Result<Option<Sent>> {
        let (id, space, recipient) = (sent.id, sent.space, sent.recipient);
        let org = self.homed_at(recipient).await?;
        let submit = async |step| submit(client, org, recipient, id, step).await;
        let own = self
            .run(move |ctx| Ok(recipient == ctx.principal()?))
            .await?;
        // Another member brought the recipient in meanwhile.
        let brought_in = match sent.phase {
            _ if sent.joined => false,
            Phase::Submit(_) | Phase::Answer if own => {
                !self.own_device_outside(space, recipient).await?
            }
            Phase::Seal(_) | Phase::Submit(_) | Phase::Answer if !own => {
                self.run(move |ctx| Ok(!members_of(ctx, space, recipient)?.is_empty()))
                    .await?
            }
            _ => false,
        };
        if brought_in {
            let joined = Sent {
                joined: true,
                ..sent
            };
            return self
                .settle_introduction(joined.at(Phase::Close(Next::Again)))
                .await;
        }
        // What was asked ended here: the other side is not left with a question nobody waits for.
        let (invitation, asks) = (
            sent.invitation,
            matches!(
                sent.phase,
                Phase::Seal(_) | Phase::Submit(_) | Phase::Answer
            ),
        );
        if asks
            && !self
                .run(move |ctx| permission::is_open(ctx, space, recipient, &invitation))
                .await?
        {
            let over = sent.ended(Outcome::NotAdmitted);
            return self
                .settle_introduction(sent.at(Phase::Close(Next::Report(over))))
                .await;
        }
        let next = match &sent.phase {
            Phase::Done(_) | Phase::Unheard(_) => return Ok(None),
            Phase::Seal(invitation) => {
                let keys = self.introduction_keys(client, kt, space, recipient).await?;
                match keys {
                    Some(keys) => {
                        let invitation = (**invitation).clone();
                        let sealed = self
                            .run(move |ctx| {
                                let statement = &invitation.statement;
                                // The two people of a direct space introduce themselves.
                                let cards = match statement.group.membership {
                                    rtk_mls::MembershipLock::Pair(..) => Vec::new(),
                                    _ => identity_card::for_invitation(ctx, statement)?,
                                };
                                let handoff = JoinHandoff::Invitation(invitation, cards);
                                seal(ctx, id, recipient, &keys, handoff)
                            })
                            .await?;
                        Phase::Submit(sealed)
                    }
                    // This person's new device has shown no card yet: it was just linked, or is off.
                    None if self.own_device_outside(space, recipient).await? => return Ok(None),
                    // Every device it has here is in.
                    None if own || sent.joined => Phase::Done(IntroductionStatus::Accepted),
                    None => return Err(Outcome::PolicyInputStale.into()),
                }
            }
            Phase::Submit(bytes) => {
                match submit(IntroductionStep::Introduce(bytes.clone())).await {
                    // The recipient ended it before this device heard that it had arrived.
                    Err(error) if error.outcome() == Outcome::CasConflict => Phase::Answer,
                    submitted => {
                        submitted?;
                        Phase::Answer
                    }
                }
            }
            Phase::Answer => {
                let content = read(client, org, recipient, id).await?;
                match content.answer {
                    _ if content.ended => {
                        Phase::Done(sent.ended(Outcome::DeclinedByRecipientPolicy))
                    }
                    Some(answer) => return self.admit_answer(client, kt, sent, answer).await,
                    None => return Ok(None),
                }
            }
            Phase::Commit {
                pending,
                device,
                key,
                answer,
            } => {
                let (pending, device, key, answer) = (*pending, *device, *key, *answer);
                if self.commit_waits(pending).await? {
                    if self.is_direct(space).await? {
                        // The space went live here with the offer: its sequencer learns of it now.
                        self.publish_space(client, space).await?;
                    }
                    client.flush();
                    if let Err(error) = self.commit_native_change(client, pending.commit).await
                        && self.commit_waits(pending).await?
                    {
                        return Err(error);
                    }
                }
                match self.outbox_status(pending.commit).await? {
                    // Another commit or a change of policy was sequenced first. The answer still
                    // stands, for what that made, once this device has it.
                    crate::OutboxStatus::Failed(
                        Outcome::EpochStale | Outcome::CasConflict | Outcome::PolicyInputStale,
                    ) => {
                        self.settle_introduction(sent.at(Phase::Answer)).await?;
                        return Ok(None);
                    }
                    crate::OutboxStatus::Failed(outcome) => return Err(outcome.into()),
                    status => {
                        if let crate::OutboxStatus::Accepted { seq } = status
                            && let Some(admitted) = &mut sent.admitted
                        {
                            admitted.at = Some(seq);
                        }
                        let welcome = self.welcome(pending).await?;
                        let sealed = self
                            .run(move |ctx| {
                                let to = [(device, key)].into();
                                seal(ctx, id, recipient, &to, JoinHandoff::Welcome(welcome))
                            })
                            .await?;
                        Phase::Welcome {
                            device,
                            answer,
                            sealed,
                        }
                    }
                }
            }
            Phase::Welcome {
                device,
                answer,
                sealed,
            } => match submit(IntroductionStep::Welcome(sealed.clone())).await {
                // The recipient ended it without ever having had this Welcome.
                Err(error) if error.outcome() == Outcome::PolicyDenied => {
                    let declined = sent.ended(Outcome::DeclinedByRecipientPolicy);
                    Phase::Remove(*device, Next::Report(declined))
                }
                // It lapsed. Whether the recipient had the Welcome before is not known any more,
                // and a member is not removed on a guess.
                Err(error) if error.outcome() == Outcome::NotFound => {
                    Phase::Done(IntroductionStatus::Accepted)
                }
                submitted => {
                    submitted?;
                    Phase::Joining {
                        device: *device,
                        answer: *answer,
                    }
                }
            },
            Phase::Joining { device, answer } => {
                let (device, admitted) = (*device, *answer);
                let content = read(client, org, recipient, id).await?;
                if content.joined {
                    // It is in. Its other devices are asked next, where the space takes more.
                    return self
                        .ask_again(Sent {
                            joined: true,
                            ..sent
                        })
                        .await;
                }
                let Some(refusal) = content
                    .answer
                    .filter(|answer| rtk_crypto::sha256(answer) != admitted)
                else {
                    return Ok(None);
                };
                let refused = self
                    .run_changed(move |ctx| {
                        let (from, _, handoff) = open(ctx, id, recipient, &refusal, None)?;
                        Ok(from == device && matches!(handoff, JoinHandoff::Declined))
                    })
                    .await?;
                if !refused {
                    return Err(Outcome::Malformed.into());
                }
                let declined = sent.ended(Outcome::DeclinedByRecipientPolicy);
                Phase::Remove(device, Next::Report(declined))
            }
            Phase::Remove(device, next) => {
                let device = *device;
                let held = sent.clone();
                let (closed, silent, inside) = self
                    .run(move |ctx| {
                        let members = members_of(ctx, space, recipient)?;
                        let inside = is_member(ctx, space)? && members.contains(&device);
                        let closed = is_closed(ctx, space)?;
                        Ok((closed, held.never_joined(ctx, device)?, inside))
                    })
                    .await?;
                // It may have joined and written since this device last read the space, or have been
                // let in again by somebody else.
                if silent && !closed && !self.read_to_end().contains(&space) {
                    return Ok(None);
                }
                if inside && !silent && !closed {
                    let phase = match next {
                        Next::Again => {
                            let joined = Sent {
                                joined: true,
                                ..sent
                            };
                            return self.ask_again(joined).await;
                        }
                        Next::Report(_) => Next::Report(IntroductionStatus::Accepted),
                        Next::Forget => Next::Forget,
                    };
                    return self.settle_introduction(sent.at(Phase::Close(phase))).await;
                }
                match self.remove_unjoined(client, &sent, device).await {
                    // This device may invite but not remove. Whoever may has to do it before the
                    // recipient can be invited again, and the sender is told so until then.
                    Err(error) if error.outcome() == Outcome::PolicyDenied => {
                        tracing::debug!(%space, %device, "a device that did not join stays in the space until an administrator removes it");
                        if matches!(next, Next::Again) {
                            let denied = sent.ended(Outcome::PolicyDenied);
                            let left = sent.at(Phase::Remove(device, Next::Report(denied)));
                            self.settle_introduction(left).await?;
                        }
                        return Ok(None);
                    }
                    removed => {
                        removed?;
                        Phase::Close(next.clone())
                    }
                }
            }
            Phase::Close(next) => {
                match submit(IntroductionStep::End).await {
                    // What the broker refuses to end has nothing left to end there: it never
                    // arrived, or lapsed.
                    Err(error) if waits(&error) => return Err(error),
                    _ => {}
                }
                match next {
                    Next::Report(status) => Phase::Done(status.clone()),
                    Next::Again => return self.ask_again(sent).await,
                    Next::Forget => {
                        self.run_changed(move |ctx| {
                            let key = sent_key(space, recipient);
                            // It may have been sent again since.
                            if let Some(held) = ctx.tx.get::<Sent>(SENT, &key)?
                                && matches!(held.phase, Phase::Close(Next::Forget))
                            {
                                ctx.tx.delete(SENT, &key)?;
                            }
                            Ok(())
                        })
                        .await?;
                        return Ok(None);
                    }
                }
            }
        };
        self.settle_introduction(sent.at(next)).await
    }

    /// Invite the recipient again, to what the space is now, in an exchange of its own.
    async fn ask_again(&self, sent: Sent) -> Result<Option<Sent>> {
        self.run_changed(move |ctx| {
            let (space, recipient) = (sent.space, sent.recipient);
            let Some(held) = ctx.tx.get::<Sent>(SENT, &sent_key(space, recipient))? else {
                return Ok(None);
            };
            if held.id != sent.id || matches!(held.phase, Phase::Close(Next::Forget)) {
                return Ok(Some(held));
            }
            if matches!(held.phase, Phase::Remove(_, Next::Forget)) {
                // Withdrawn, and the device it would have replaced is in after all.
                let forgotten = held.at(Phase::Close(Next::Forget));
                put_sent(ctx, &forgotten)?;
                return Ok(Some(forgotten));
            }
            let (note, asked) = (held.note, held.invitation);
            let joined = if asked == sent.invitation {
                sent.joined
            } else {
                held.joined
            };
            let next = match verdict(space::invite_again(ctx, space, recipient, note, &asked))? {
                Ok(invitation) => Sent::new(ctx, invitation, joined)?,
                Err(outcome) => {
                    let over = sent.ended(outcome);
                    let ended_by = held.ended_by;
                    Sent { ended_by, ..sent }.at(Phase::Done(over))
                }
            };
            put_sent(ctx, &next)?;
            Ok(Some(next))
        })
        .await
    }

    /// Admit the device behind `answer`, if it answers exactly what was asked and the space is
    /// still what it was asked to join.
    async fn admit_answer(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        sent: Sent,
        answer: ByteBuf,
    ) -> Result<Option<Sent>> {
        let (id, recipient) = (sent.id, sent.recipient);
        let digest = rtk_crypto::sha256(&answer);
        let (device, key, handoff) = self
            .run_changed(move |ctx| open(ctx, id, recipient, &answer, None))
            .await?;
        let JoinHandoff::Offer(offer) = handoff else {
            return Err(Outcome::Malformed.into());
        };
        if space::invitation_digest(&offer.invitation)? != sent.invitation
            || offer.certificate.statement.device != device
            || offer.certificate.statement.principal != recipient
        {
            return Err(Outcome::Malformed.into());
        }
        // Whoever answered has to be introduced to the members, and they to it, or nobody is added.
        self.prepare_introductions(client, kt, sent.space, recipient)
            .await?;
        let next = self
            .run_changed(move |ctx| {
                let key_of = sent_key(sent.space, recipient);
                // It was withdrawn since this step began.
                if ctx
                    .tx
                    .get::<Sent>(SENT, &key_of)?
                    .is_none_or(|held| held.id != id || !matches!(held.phase, Phase::Answer))
                {
                    return ctx.tx.get(SENT, &key_of);
                }
                // The recipient signs a consent again before it lapses: the commit must still
                // find it standing.
                if offer.consent.statement.expiry <= ctx.now.saturating_add(CONSENT_LEFT) {
                    return Ok(None);
                }
                let statement = &offer.invitation.statement;
                if matches!(
                    statement.group.membership,
                    rtk_mls::MembershipLock::Unlocked | rtk_mls::MembershipLock::Solo(_)
                ) && !space::invitation_stands(ctx, statement)?
                {
                    let next = sent.at(Phase::Close(Next::Again));
                    put_sent(ctx, &next)?;
                    return Ok(Some(next));
                }
                let pending = space::admit(ctx, offer)?;
                crate::space_management::bind_admission(ctx, pending)?;
                let admitted = Some(Admitted {
                    at: None,
                    spoken: spoken(ctx, sent.space, device)?,
                });
                let next = Sent { admitted, ..sent }.at(Phase::Commit {
                    pending,
                    device,
                    key,
                    answer: digest,
                });
                put_sent(ctx, &next)?;
                Ok(Some(next))
            })
            .await?;
        client.flush();
        Ok(next)
    }

    /// Remove a device that was admitted and did not join, unless it is out. A space that this device
    /// is not in takes no removal, and nothing new is read there.
    async fn remove_unjoined(
        &self,
        client: &BrokerClient,
        sent: &Sent,
        device: DeviceId,
    ) -> Result<()> {
        let (space, recipient, invitation) = (sent.space, sent.recipient, sent.invitation);
        let held = sent.clone();
        let commit = self
            .run_changed(move |ctx| {
                if is_closed(ctx, space)? || !held.never_joined(ctx, device)? {
                    return Ok(None);
                }
                let commit = crate::space_management::queue_removal(ctx, space, device)?;
                // Whoever is invited again is taken out by that same decision.
                permission::order(ctx, space, recipient, &invitation, commit)?;
                Ok(Some(commit))
            })
            .await?;
        if let Some(commit) = commit {
            client.flush();
            self.commit_native_change(client, commit).await?;
        }
        Ok(())
    }

    async fn commit_waits(&self, pending: PendingAdmission) -> Result<bool> {
        Ok(matches!(
            self.outbox_status(pending.commit).await?,
            crate::OutboxStatus::Queued | crate::OutboxStatus::Held(_)
        ))
    }

    async fn is_direct(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            Ok(matches!(
                space::load(ctx.tx, space)?.group.membership,
                rtk_mls::MembershipLock::Pair(..)
            ))
        })
        .await
    }

    /// Keep what `sent` came to, unless it was withdrawn or asked again since the step began: then
    /// that goes on.
    async fn settle_introduction(&self, sent: Sent) -> Result<Option<Sent>> {
        self.run_changed(move |ctx| {
            let key = sent_key(sent.space, sent.recipient);
            let Some(held) = ctx.tx.get::<Sent>(SENT, &key)? else {
                return Ok(None);
            };
            let anew = held.invitation != sent.invitation;
            let overtaken = matches!(held.phase, Phase::Close(Next::Forget | Next::Again))
                || anew && matches!(held.phase, Phase::Remove(_, Next::Again));
            // Withdrawn while its dead device could not be taken out, which still has to be.
            let stays = matches!(held.phase, Phase::Remove(_, Next::Forget))
                && matches!(sent.phase, Phase::Remove(..));
            if held.id != sent.id || overtaken || stays {
                return Ok(Some(held));
            }
            // Its person invited again while this step was taken.
            let sent = Sent {
                invitation: held.invitation,
                until: held.until,
                note: held.note,
                ended_by: held.ended_by,
                ..sent
            };
            // Withdrawn while its dead device was taken out.
            let sent = match held.phase {
                Phase::Remove(_, Next::Forget) => sent.at(Phase::Close(Next::Forget)),
                _ => sent,
            };
            put_sent(ctx, &sent)?;
            Ok(Some(sent))
        })
        .await
    }

    /// The introduction keys of the recipient's current devices that are not in `space`, or `None`
    /// when there is none.
    async fn introduction_keys(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        space: SpaceId,
        recipient: PrincipalId,
    ) -> Result<Option<BTreeMap<DeviceId, X25519Public>>> {
        let known = self
            .run(move |ctx| Ok(facts::load(ctx.tx, recipient)?.is_some()))
            .await?;
        let org = match kt {
            // Of somebody never met, only a log tells whose they are.
            Some(kt) if !known => match self.proof_of_stranger(kt, recipient).await {
                Ok((log, _)) => log.partner(),
                Err(error) if crate::receive::item_error(&error) => None,
                Err(error) => return Err(error),
            },
            _ => self.homed_at(recipient).await?,
        };
        let cards = cards_at(client, org, recipient).await?;
        let outside: Vec<_> = self
            .run(move |ctx| {
                let members = members_of(ctx, space, recipient)?;
                let mut outside = Vec::new();
                for (device, card) in cards.cards {
                    if !members.contains(&device) && may_enter(ctx, space, recipient, device)? {
                        outside.push((device, card));
                    }
                }
                Ok(outside)
            })
            .await?;
        // Nothing to learn, which wakes nobody who waits for a change.
        if outside.is_empty() {
            return Ok(None);
        }
        let keys = self
            .run_changed(move |ctx| {
                let mut keys = BTreeMap::new();
                for (device, card) in outside {
                    let accepted = verdict(
                        rtk_codec::from_slice::<IntroductionCard>(&card)
                            .map_err(SdkError::from)
                            .and_then(|card| accept_card(ctx, card, recipient)),
                    )?;
                    match accepted {
                        Ok((signed, key)) if signed == device => {
                            keys.insert(device, key);
                        }
                        _ => tracing::debug!(%device, "introduction card refused"),
                    }
                }
                // Nobody is asked about a space that would not take them.
                if !keys.is_empty() && !space::takes(ctx, space, recipient)? {
                    return Err(Outcome::PolicyDenied.into());
                }
                Ok(keys)
            })
            .await?;
        if keys.is_empty() {
            return Ok(None);
        }
        if let Some(kt) = kt
            && !self.any_current(recipient, &keys).await?
        {
            self.refresh_principal_kt(kt, recipient).await?;
        }
        self.run(move |ctx| {
            let mut current = BTreeMap::new();
            for (device, key) in keys {
                if current_device(ctx, recipient, device)? {
                    current.insert(device, key);
                }
            }
            Ok((!current.is_empty()).then_some(current))
        })
        .await
    }

    /// Whether `recipient` is this endpoint's own principal and has an active device that is not in
    /// `space`.
    async fn own_device_outside(&self, space: SpaceId, recipient: PrincipalId) -> Result<bool> {
        self.run(move |ctx| {
            if recipient != ctx.principal()? {
                return Ok(false);
            }
            let members = members_of(ctx, space, recipient)?;
            let facts = facts::load(ctx.tx, recipient)?;
            for entry in facts.iter().flat_map(|facts| &facts.chain) {
                let device = entry.certificate.statement.device;
                let key = facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, recipient, device);
                if !members.contains(&device) && verdict(key)?.is_ok() {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }

    async fn any_current(
        &self,
        principal: PrincipalId,
        keys: &BTreeMap<DeviceId, X25519Public>,
    ) -> Result<bool> {
        let devices: Vec<DeviceId> = keys.keys().copied().collect();
        self.run(move |ctx| {
            for device in devices {
                if current_device(ctx, principal, device)? {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }
}

/// What this principal's consent makes of an invitation now.
enum Decided {
    /// Nothing is to be sent: its controller decides, the answer stands, or it is moot.
    Waits,
    Offer(Asked, ByteBuf),
    Declined,
}

/// Whether an invitation from `sender` into a space with this `lock` is put before `me` at all. Into
/// a note-to-self only its owner's own devices are asked, by another device of the owner's (§6.11)
/// that is not `withheld` its rights for a recovery somebody objected to (§4.6).
fn answerable(
    lock: &rtk_mls::MembershipLock,
    sender: PrincipalId,
    me: PrincipalId,
    withheld: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    Ok(match lock {
        rtk_mls::MembershipLock::Pair(..) | rtk_mls::MembershipLock::Unlocked => true,
        rtk_mls::MembershipLock::Solo(owner) => *owner == sender && *owner == me && !withheld()?,
        rtk_mls::MembershipLock::BridgedPair { .. } => false,
    })
}

/// Ask this principal's manifest about an invitation that `sender` sent it from the device `from`,
/// whose introduction key comes with it (§12.9).
fn decide(
    ctx: &mut Ctx<'_>,
    id: IntroductionId,
    sender: PrincipalId,
    from: (DeviceId, X25519Public),
    invitation: Signed<Invitation>,
) -> Result<Decided> {
    let (device, key) = from;
    let statement = &invitation.statement;
    let own = ctx.principal()?;
    let open = answerable(&statement.group.membership, sender, own, || {
        crate::identity_journal::withholds_high_risk(ctx, sender, device)
    })?;
    if !open || statement.inviter != sender || statement.inviter_device != device {
        return Err(Outcome::PolicyDenied.into());
    }
    let asked = Asked {
        space: statement.space,
        invitation: space::invitation_digest(&invitation)?,
        device,
        key,
    };
    // Either another member brought this device in meanwhile, and the sender ends this once it sees
    // that in the space, or this device has yet to learn that it was removed. Both settle later.
    if is_member(ctx, asked.space)? {
        return Ok(Decided::Waits);
    }
    Ok(match space::consider(ctx, invitation)? {
        JoinDecision::Held { .. } => {
            put_received(ctx, id, &Received::Held(asked))?;
            Decided::Waits
        }
        JoinDecision::Offer(offer) => {
            Decided::Offer(asked, answer(ctx, id, sender, asked, *offer)?)
        }
        JoinDecision::Declined => Decided::Declined,
    })
}

/// What became of an invitation that is held or answered here. While its sender is away a
/// join-consent lapses: the consent given still stands, so it is signed again over a fresh
/// KeyPackage. One the manifest gives no more is taken back.
fn stands(
    ctx: &mut Ctx<'_>,
    id: IntroductionId,
    sender: PrincipalId,
    asked: Asked,
) -> Result<Decided> {
    if is_member(ctx, asked.space)? {
        space::burn_invitation(ctx, asked.space, &asked.invitation)?;
        put_received(ctx, id, &Received::Done)?;
        return Ok(Decided::Waits);
    }
    if space::in_airlock(ctx, asked.space, &asked.invitation)? {
        return Ok(Decided::Waits);
    }
    if !space::still_consents(ctx, &asked.invitation)? {
        return Ok(Decided::Declined);
    }
    let sent = matches!(
        ctx.tx.get(RECEIVED, id.as_bytes())?,
        Some(Received::Answered(_))
    );
    if sent && space::offer_stands(ctx, &asked.invitation)? {
        return Ok(Decided::Waits);
    }
    Ok(match space::standing_offer(ctx, &asked.invitation)? {
        Some(offer) => Decided::Offer(asked, answer(ctx, id, sender, asked, offer)?),
        None => Decided::Declined,
    })
}

/// Refuse another exchange once this device has too many open.
fn room_to_send(ctx: &Ctx<'_>) -> Result<()> {
    let open = ctx
        .tx
        .scan::<Sent>(SENT, &[])?
        .into_iter()
        .filter(|(_, sent)| sent.open())
        .count();
    if open >= 128 {
        return Err(Outcome::Overloaded.into());
    }
    Ok(())
}

/// What a sender asks about an introduction, where its recipient is served: at this endpoint's own
/// broker, or at the one of the partner `org`, to which its own hands the request (§18.1).
async fn ask<B, R>(
    client: &BrokerClient,
    org: Option<OrgId>,
    body: B,
    across: impl FnOnce(B) -> AcrossRequest,
) -> Result<R>
where
    B: rtk_proto::FrameBody,
    R: rtk_proto::FrameBody,
{
    match org {
        None => client.request(&body, WAIT).await,
        Some(org) => {
            let request = across(body);
            client
                .request(&IntroductionAcross { org, request }, WAIT)
                .await
        }
    }
}

async fn cards_at(
    client: &BrokerClient,
    org: Option<OrgId>,
    principal: PrincipalId,
) -> Result<IntroductionCards> {
    let read = IntroductionCardRead { principal };
    ask(client, org, read, AcrossRequest::Cards).await
}

async fn submit(
    client: &BrokerClient,
    org: Option<OrgId>,
    recipient: PrincipalId,
    id: IntroductionId,
    step: IntroductionStep,
) -> Result<()> {
    let step = IntroductionSubmit {
        recipient,
        id,
        step,
    };
    let _: Accepted = ask(client, org, step, AcrossRequest::Submit).await?;
    rtk_env::failpoint!("introduction.after_step")?;
    Ok(())
}

async fn read(
    client: &BrokerClient,
    org: Option<OrgId>,
    recipient: PrincipalId,
    id: IntroductionId,
) -> Result<IntroductionContent> {
    let read = IntroductionRead { recipient, id };
    ask(client, org, read, AcrossRequest::Read).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtk_mls::MembershipLock;

    /// Whoever passes a space of theirs off as somebody's note-to-self is refused before the person
    /// is asked, and so is a device of the person's own whose recovery met an objection.
    #[test]
    fn only_an_owners_own_standing_device_invites_into_a_note_to_self() {
        let [me, other] = [1, 2].map(|id| PrincipalId::from_bytes([id; 16]));
        for (owner, sender, withheld, asks) in [
            (me, me, false, true),
            (me, me, true, false),
            (me, other, false, false),
            (other, other, false, false),
            (other, me, false, false),
        ] {
            let lock = MembershipLock::Solo(owner);
            let answer = answerable(&lock, sender, me, || Ok(withheld)).unwrap();
            assert_eq!(answer, asks, "{owner:?} {sender:?} {withheld}");
        }
        assert!(answerable(&MembershipLock::Unlocked, other, me, || Ok(true)).unwrap());
    }
}
