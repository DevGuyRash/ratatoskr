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
    IntroductionSubmit, IntroductionSummary, Introductions, RefusedWelcome,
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
/// The session it was published in. A broker that lost its disk ends every session, and what it was
/// put back from may not hold the card (§19).
const PUBLISHED_IN: &[u8] = b"introduction-card-session";
const SENT: &str = "introduction-sent";
/// One automatic question per direct space and linked device, including after a refusal.
const ASKED_DEVICE: &str = "direct-asked-device";
// Give the first member a head start, without relying on it being online.
const LINK_WAIT: &str = "direct-link-wait";
const HEAD_START: DurationMs = DurationMs::from_mins(1);
const UNSUPPORTED: &[u8] = b"introduction-unsupported";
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
    /// The recipient agreed and is in the space. Whether each of its devices took its place there is
    /// another matter: [`SentIntroduction::unheard`].
    Accepted,
    /// It ended with this outcome.
    Ended(Outcome),
}
/// An introduction or invitation this principal sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentIntroduction {
    pub direct: bool,
    /// Exact stays of the devices in the notice.
    pub admissions: BTreeMap<DeviceId, Seq>,
    /// Whether a crossing ordinary direct proposal can take its place.
    pub reuse_direct: bool,
    pub space: SpaceId,
    pub recipient: PrincipalId,
    pub until: Timestamp,
    pub status: IntroductionStatus,
    /// Whether the recipient's broker has it. Until then nobody was asked.
    pub submitted: bool,
    /// Who ended it through the space, if somebody did.
    pub ended_by: Option<PrincipalId>,
    /// Devices of the recipient that this one added to the space, that are in it still, and of which
    /// it does not know whether they joined. A member that only reads can look like one that never
    /// came, so nothing is done about them: a person decides.
    pub unheard: Vec<DeviceId>,
    /// Devices that were added and signed that they do not join. They are removed once this device
    /// can and may; whoever administers the space can do it by hand.
    pub refused: Vec<DeviceId>,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reuse_direct: bool,
    /// The exchange under way. One that is asked again gets another.
    id: IntroductionId,
    space: SpaceId,
    recipient: PrincipalId,
    /// An automatic invitation covers only the computers explicitly linked.
    /// A manual invitation has no device filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked: Option<BTreeSet<DeviceId>>,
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
}

// Retain the sealed step for offline delivery while its admission is outstanding.
const SEALED_WELCOME: &str = "introduction-sealed-welcome";

/// Devices admitted by invitation until they join or leave.
const ADMITTED: &str = "introduction-admitted";
/// One admission of a device, and what is known of whether the device joined by it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Admitted {
    #[serde(default)]
    observer: bool,
    recipient: PrincipalId,
    /// The position of the commit. `None` for an admission by a version that did not keep it.
    at: Option<Seq>,
    /// How much the device had sent in the space before.
    spoken: u64,
    /// When the invitation ends.
    until: Timestamp,
    word: Option<Word>,
}
/// What an admitted device said about it. Silence is no word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Word {
    Joined,
    Refused,
}

/// A device does not take the Welcome it was sent in this exchange, so it did not join by it, and it
/// asks to be removed (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WelcomeRefusal {
    pub introduction: IntroductionId,
    pub space: SpaceId,
    pub device: DeviceId,
}
impl Statement for WelcomeRefusal {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.welcome-refusal", KeyClass::Device)
    }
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
    /// Only an earlier version kept these two. It removed whoever it had heard nothing of, so
    /// [`kept_sent`] turns them into what that is: a device that is not known to have joined.
    Unheard(DeviceId),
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
            reuse_direct: statement.reuse_direct,
            id: IntroductionId::from_bytes(ctx.random()),
            space: statement.space,
            recipient: statement.invitee,
            linked: None,
            until: statement.expires,
            invitation: space::invitation_digest(&invitation)?,
            note: statement.note.clone(),
            joined,
            phase: Phase::Seal(Box::new(invitation)),
            ended_by: None,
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
    /// its roster says, where this device has it.
    fn status(&self, ctx: &mut Ctx<'_>) -> Result<Option<IntroductionStatus>> {
        let (space, recipient) = (self.space, self.recipient);
        let own = recipient == ctx.principal()?;
        match &self.phase {
            Phase::Close(Next::Forget) => return Ok(None),
            Phase::Done(status @ IntroductionStatus::Ended(_))
            | Phase::Close(Next::Report(status @ IntroductionStatus::Ended(_))) => {
                return Ok(Some(status.clone()));
            }
            // This person is in the space through this device: another one is in once it says so.
            Phase::Commit { .. } | Phase::Welcome { .. } | Phase::Joining { .. }
                if own && !self.joined =>
            {
                return Ok(Some(IntroductionStatus::Pending));
            }
            // It is for after they are out.
            _ if permission::waits_for_removal(ctx, space, recipient, &self.invitation)? => {
                return Ok(Some(IntroductionStatus::Pending));
            }
            _ => {}
        }
        let came = self.joined
            || matches!(
                self.phase,
                Phase::Done(_) | Phase::Close(Next::Report(_)) | Phase::Joining { .. }
            );
        Ok(Some(
            if ((own || !is_member(ctx, space)?) && came)
                || (!own && has_member(ctx, space, recipient)?)
            {
                IntroductionStatus::Accepted
            } else if permission::is_open(ctx, space, recipient, &self.invitation)? {
                IntroductionStatus::Pending
            } else {
                IntroductionStatus::Ended(Outcome::NotAdmitted)
            },
        ))
    }
    /// The device it is letting in, which has not said yet whether it joined.
    fn admitting_device(&self) -> Option<DeviceId> {
        match self.phase {
            Phase::Commit { device, .. }
            | Phase::Welcome { device, .. }
            | Phase::Joining { device, .. } => Some(device),
            _ => None,
        }
    }
    fn open(&self) -> bool {
        !matches!(self.phase, Phase::Done(_))
    }
    /// Whether nothing the recipient answered in this exchange lets it in any more. An exchange
    /// that goes on with another invitation keeps the yes for that one.
    fn over(&self) -> bool {
        matches!(
            self.phase,
            Phase::Done(_) | Phase::Close(Next::Report(_) | Next::Forget)
        )
    }
    /// The offer may lapse while the broker still holds the device's answer about its Welcome.
    fn admitting(&self) -> bool {
        self.admitting_device().is_some() || matches!(self.phase, Phase::Close(Next::Again))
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
    /// Whose device it is. Records from before this field have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender: Option<PrincipalId>,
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
    card.principal.begun(ctx.now)?;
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
        ctx.bounds()?.kt_max_staleness(),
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
    // A bundle can carry the complete card set. The network still bounds its own frames.
    let limits = rtk_codec::Limits {
        max_size: rtk_proto::MAX_BUNDLE_LEN,
        ..Default::default()
    };
    let sealed: SealedStep = rtk_codec::from_slice_with_limits(bytes, limits)?;
    let Some(share) = sealed.shares.get(&ctx.inner.device) else {
        // Another device of this principal opens it, or nobody ever will.
        let mut other = false;
        for device in sealed.shares.keys() {
            other |= facts::has_device(ctx.tx, ctx.principal()?, *device)?;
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
    let mut step: Step = rtk_codec::from_slice_with_limits(&bytes, limits)?;
    if let Some(proof) = shown {
        step.card.principal.shown_by(proof);
    }
    let (device, key) = accept_card(ctx, step.card, from)?;
    Ok((device, key, step.handoff))
}

fn sent_key(space: SpaceId, recipient: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), recipient.as_bytes()].concat()
}
/// One device of one person: two people can have one device number.
type PersonDevice = (PrincipalId, DeviceId);

fn admitted_key(space: SpaceId, (person, device): PersonDevice) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        device.as_bytes(),
        person.as_bytes(),
    ]
    .concat()
}
/// Signed removal requests awaiting publication, with a separate user-visible result
/// that survives publication and removal until a new admission.
const REFUSAL: &str = "welcome-refusal";
const FAILED: &str = "welcome-failed";

#[derive(Serialize, Deserialize)]
struct Failure {
    principal: PrincipalId,
    direct: bool,
}

pub(crate) fn failures(ctx: &Ctx<'_>, only: Option<SpaceId>) -> Result<Vec<String>> {
    let mut notices = Vec::new();
    for (key, failure) in ctx.tx.scan::<Failure>(FAILED, &[])? {
        let (space, device) = admitted_place(&key)?;
        if only.is_some_and(|s| s != space) {
            continue;
        }
        let peer = failure.principal;
        let next = if failure.direct {
            format!("Start a new conversation with `rtk dm {peer} --new`.")
        } else if key == admitted_key(space, (ctx.principal()?, ctx.inner.device)) {
            format!("Ask {peer} for a fresh invitation.")
        } else {
            format!("To invite again use `rtk invite {space} {peer}`.")
        };
        notices.push(format!("Device {device} did not join {space} and requested removal. The old invitation cannot be reused. {next}"));
    }
    Ok(notices)
}

/// Sign only for the invitation and package that this device consented to, and
/// for an authenticated Add. Never open the MLS group to decline it.
pub(crate) fn refuse_welcome(ctx: &Ctx<'_>, welcome: &crate::Welcome) -> Result<()> {
    let invitation = &welcome.invitation.statement;
    let space = invitation.space;
    let device = ctx.inner.device;
    if is_member(ctx, space)? || invitation.invitee != ctx.principal()? {
        return Err(Outcome::CasConflict.into());
    }
    let key = match crate::succession::invited_to(ctx, invitation)? {
        Some((key, _)) => key,
        None => crate::sequencer::named(ctx, invitation.sequencer)?
            .map_or(ctx.inner.trust.broker, |partner| partner.key),
    };
    let commit = welcome.commit.verify(&key)?;
    let header = &welcome.commit_header.statement;
    let inviter = facts::load(ctx.tx, invitation.inviter)?.ok_or(Outcome::PolicyInputStale)?;
    if commit.space != space
        || header.space != space
        || commit.header_digest != welcome.commit_header.digest()?
        || header.sender_device != invitation.inviter_device
        || header.op_class != rtk_types::OpClass::Membership
        || !inviter.keys_of(header.sender_device).any(|key| {
            welcome.commit_header.verify(key).is_ok() && welcome.invitation.verify(key).is_ok()
        })
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let joined_at = commit.seq;
    let package = rtk_mls::Group::welcome_recipient(&welcome.welcome)?;
    let key = admitted_key(space, (ctx.principal()?, device));
    let Some(pending) = ctx
        .tx
        .get::<space::PendingJoin>(crate::store::kind::JOIN, &package.0)?
    else {
        if ctx.tx.exists(FAILED, &key)? {
            return Ok(());
        }
        return Err(Outcome::NotAdmitted.into());
    };
    if pending.invitation.as_ref() != Some(&welcome.invitation)
        || pending.consent.statement.key_package_ref != package
        || pending.consent.statement.expiry <= commit.delivered_at
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let signed = Signed::sign(
        RefusedWelcome {
            space,
            device,
            joined_at,
            package,
        },
        ctx.inner.keys().signing(),
    )?;
    crate::join_packages::end(ctx, package)?;
    ctx.tx
        .put(REFUSAL, &crate::store::seq_key(space, joined_at), &signed)?;
    ctx.tx.put(
        FAILED,
        &key,
        &Failure {
            principal: invitation.inviter,
            direct: matches!(invitation.policy.kind, space::SpaceKind::Direct { .. }),
        },
    )?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "declined the Welcome and queued a signed removal request",
        space,
        device,
        seq = joined_at
    );
    Ok(())
}

pub(crate) fn joined_here(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    let own = (ctx.principal()?, ctx.inner.device);
    ctx.tx.delete(FAILED, &admitted_key(space, own))
}

/// Record the position for every witnessed Add, including link and airlock admissions.
pub(crate) fn observed(
    ctx: &Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    at: Timestamp,
    member: &rtk_proto::DeviceCertificate,
    own: bool,
) -> Result<()> {
    let who = (member.principal, member.device);
    let key = admitted_key(space, who);
    ctx.tx.delete(FAILED, &key)?;
    if ctx
        .tx
        .get::<Admitted>(ADMITTED, &key)?
        .is_some_and(|a| a.at == Some(seq))
    {
        return Ok(());
    }
    ctx.tx.put(
        ADMITTED,
        &key,
        &Admitted {
            recipient: member.principal,
            at: Some(seq),
            spoken: spoken(ctx, space, who)?,
            until: at.saturating_add(rtk_broker::wire::WELCOME_KEPT),
            word: None,
            observer: !own,
        },
    )
}

/// A broker cannot accuse a member of refusing, or replay a refusal after a later Add.
pub(crate) fn receive_refusal(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    signed: &Signed<RefusedWelcome>,
) -> Result<()> {
    let value = &signed.statement;
    let device = value.device;
    if value.space != space {
        return Ok(());
    }
    // The key tells apart two people with this number. One who came in by another admission has
    // nothing to do with this one.
    let mut asked = None;
    for member in space::roster(ctx, space)? {
        let slot = crate::chain::slot_of(ctx.tx, space, &member)?;
        if member.device == device
            && crate::acknowledgment::member_since(ctx.tx, space, slot)? == Some(value.joined_at)
        {
            asked = Some(member);
        }
    }
    let Some(member) = asked else {
        return Ok(());
    };
    let who = (member.principal, device);
    let key = admitted_key(space, who);
    let Some(admitted) = ctx.tx.get::<Admitted>(ADMITTED, &key)? else {
        return Ok(());
    };
    if admitted.at != Some(value.joined_at) || joined(ctx, space, who, &admitted)? {
        return Ok(());
    }
    signed.verify(&member.device_key)?;
    note_word(ctx, space, who, Word::Refused)?;
    let record = space::load(ctx.tx, space)?;
    let direct = space::direct_peer(&record, ctx.principal()?).is_some();
    ctx.tx.put(
        FAILED,
        &key,
        &Failure {
            principal: member.principal,
            direct,
        },
    )?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "verified that the device did not join and asks to be removed",
        space,
        device,
        seq = value.joined_at
    );
    Ok(())
}

pub(crate) fn join_notice(
    ctx: &Ctx<'_>,
    space: SpaceId,
    member: &rtk_proto::DeviceCertificate,
) -> Result<Option<String>> {
    let who = (member.principal, member.device);
    let Some(held) = ctx
        .tx
        .get::<Admitted>(ADMITTED, &admitted_key(space, who))?
    else {
        return Ok(None);
    };
    let slot = crate::chain::slot_of(ctx.tx, space, member)?;
    if held.at != crate::acknowledgment::member_since(ctx.tx, space, slot)?
        || joined(ctx, space, who, &held)?
    {
        return Ok(None);
    }
    Ok(Some(
        match held.word {
            Some(Word::Refused) => "Not joined. The device requested removal.",
            _ => "Added. Joining has not been confirmed.",
        }
        .into(),
    ))
}

impl Endpoint {
    pub(crate) async fn publish_refusals(&self, client: &BrokerClient) -> Result<()> {
        let pending = self
            .run(|ctx| ctx.tx.scan::<Signed<RefusedWelcome>>(REFUSAL, &[]))
            .await?;
        for (key, signed) in pending {
            let space = signed.statement.space;
            let read = signed.statement.joined_at;
            let leave = rtk_broker::wire::SpaceLeave {
                space,
                read,
                refused: Some(signed),
            };
            match client.request::<_, Accepted>(&leave, WAIT).await {
                Ok(_) => {}
                Err(error)
                    if matches!(error.outcome(), Outcome::EpochStale | Outcome::NotFound) => {}
                Err(error) => return Err(error),
            }
            self.run(move |ctx| ctx.tx.delete(REFUSAL, &key)).await?;
        }
        Ok(())
    }
}

/// The space and the device number that an [`admitted_key`] names. What is filed there names the person.
fn admitted_place(key: &[u8]) -> Result<(SpaceId, DeviceId)> {
    let part = |range: std::ops::Range<usize>| key.get(range).unwrap_or_default();
    Ok((
        SpaceId::from_bytes(crate::store::exact(part(0..16), "admitted device key")?),
        DeviceId::from_bytes(crate::store::exact(part(16..32), "admitted device key")?),
    ))
}
/// `sent` let `device` in with the commit at `at`. What it says from here on is about that.
fn note_admission(ctx: &Ctx<'_>, sent: &Sent, device: DeviceId, at: Option<Seq>) -> Result<()> {
    let who = (sent.recipient, device);
    let key = admitted_key(sent.space, who);
    let old = ctx.tx.get::<Admitted>(ADMITTED, &key)?;
    let admitted = Admitted {
        observer: false,
        recipient: sent.recipient,
        at,
        spoken: spoken(ctx, sent.space, who)?,
        until: sent.until,
        word: old.filter(|a| a.at == at).and_then(|a| a.word),
    };
    ctx.tx.put(ADMITTED, &key, &admitted)
}
/// `who` said whether it joined `space` by the admission this device made.
fn note_word(ctx: &Ctx<'_>, space: SpaceId, who: PersonDevice, word: Word) -> Result<()> {
    let key = admitted_key(space, who);
    if let Some(held) = ctx.tx.get::<Admitted>(ADMITTED, &key)?
        && held.word != Some(Word::Joined)
    {
        let word = Some(word);
        ctx.tx.put(ADMITTED, &key, &Admitted { word, ..held })?;
    }
    Ok(())
}
/// `who` signed a receipt for the message at `seq`, which only a member can have had.
pub(crate) fn heard(ctx: &Ctx<'_>, space: SpaceId, who: PersonDevice, seq: Seq) -> Result<()> {
    let Some(held) = ctx
        .tx
        .get::<Admitted>(ADMITTED, &admitted_key(space, who))?
    else {
        return Ok(());
    };
    let since = match held.at {
        Some(at) => Some(at),
        None => crate::acknowledgment::member_since(
            ctx.tx,
            space,
            crate::chain::slot(ctx.tx, space, who.0, who.1)?,
        )?,
    };
    match since {
        Some(since) if since < seq => note_word(ctx, space, who, Word::Joined),
        _ => Ok(()),
    }
}
/// The devices this one let into `space` that are in it, as far as it has read, and that nothing shows
/// to have joined. `true` for one that signed that it did not, and is in the space by that same
/// admission: only that is a reason to take it out.
fn unjoined(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<(DeviceId, Admitted, bool)>> {
    let admitted = ctx.tx.scan::<Admitted>(ADMITTED, space.as_bytes())?;
    if admitted.is_empty() || !is_member(ctx, space)? || is_closed(ctx, space)? {
        return Ok(Vec::new());
    }
    let record = space::load(ctx.tx, space)?;
    let roster = space::roster(ctx, space)?;
    let mut unjoined = Vec::new();
    for (key, admitted) in admitted {
        let (_, device) = admitted_place(&key)?;
        let since = crate::acknowledgment::member_since(
            ctx.tx,
            space,
            crate::chain::slot(ctx.tx, space, admitted.recipient, device)?,
        )?;
        if let_in_again(&admitted, since)
            || !(arrives(&record, &admitted)
                || roster
                    .iter()
                    .any(|of| of.device == device && of.principal == admitted.recipient))
            || joined(ctx, space, (admitted.recipient, device), &admitted)?
        {
            continue;
        }
        let refused =
            admitted.word == Some(Word::Refused) && since.is_some() && admitted.at == since;
        unjoined.push((device, admitted, refused));
    }
    Ok(unjoined)
}
/// Deliver outstanding Welcomes before the history that depends on them (§5.1).
pub(crate) fn bundled_welcomes(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    after: Seq,
) -> Result<Vec<rtk_proto::BundleItem>> {
    let mut items = Vec::new();
    for (invitee, admission, refused) in unjoined(ctx, space)? {
        if !refused
            && let Some((seq, introduction, sealed)) =
                ctx.tx.get::<(Seq, IntroductionId, ByteBuf)>(
                    SEALED_WELCOME,
                    &admitted_key(space, (admission.recipient, invitee)),
                )?
            && admission.at == Some(seq)
            && seq > after
        {
            items.push(rtk_proto::BundleItem::SealedWelcome {
                introduction,
                invitee,
                sealed: sealed.into_vec(),
            });
        }
    }
    Ok(items)
}

/// A file can finish an exchange this device answered. It cannot start one.
pub(crate) fn take_bundled_welcome(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    id: IntroductionId,
    bytes: &[u8],
) -> Result<Option<Outcome>> {
    if is_member(ctx, space)? {
        return Ok(None);
    }
    let Some(Received::Answered(asked) | Received::Answering(asked, _)) =
        ctx.tx.get(RECEIVED, id.as_bytes())?
    else {
        return Err(Outcome::PolicyInputStale.into());
    };
    if asked.space != space {
        return Err(Outcome::TargetMismatch.into());
    }
    let sender = match asked.sender {
        Some(sender) => Some(sender),
        None => facts::principal_of(ctx.tx, asked.device)?,
    }
    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let (device, _, handoff) = open(ctx, id, sender, bytes, None)?;
    let JoinHandoff::Welcome(welcome) = handoff else {
        return Err(Outcome::Malformed.into());
    };
    if device != asked.device || space::invitation_digest(&welcome.invitation)? != asked.invitation
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if space::rules_out(ctx, &welcome)? {
        refuse_welcome(ctx, &welcome)?;
        return Ok(Some(Outcome::DeclinedByRecipientPolicy));
    }
    space::accept_welcome(ctx, welcome)?;
    Ok(None)
}

/// The spaces with an [`Admitted`].
fn admitted_spaces(ctx: &Ctx<'_>) -> Result<BTreeSet<SpaceId>> {
    let admitted = ctx.tx.scan::<Admitted>(ADMITTED, &[])?;
    let place = |(key, _): &(Vec<u8>, Admitted)| Ok(admitted_place(key)?.0);
    admitted.iter().map(place).collect()
}
/// Whether a member that is in the space `since` then came in by a later admission than this one.
fn let_in_again(admitted: &Admitted, since: Option<Seq>) -> bool {
    admitted.at.is_some() && since > admitted.at
}
/// Whether this device has not read as far as the commit that made this admission.
fn arrives(record: &space::SpaceRecord, admitted: &Admitted) -> bool {
    admitted.at.is_some_and(|at| at > record.cursor)
}
/// Whether something shows that `who` joined `space` since it was admitted.
fn joined(ctx: &Ctx<'_>, space: SpaceId, who: PersonDevice, admitted: &Admitted) -> Result<bool> {
    Ok(admitted.word == Some(Word::Joined) || spoken(ctx, space, who)? > admitted.spoken)
}
/// Forget the admissions about which nothing is open any more: the device joined, or is out.
fn settle_admissions(ctx: &mut Ctx<'_>) -> Result<()> {
    for (key, admitted) in ctx.tx.scan::<Admitted>(ADMITTED, &[])? {
        let (space, device) = admitted_place(&key)?;
        let record = space::find(ctx.tx, space)?;
        let over = match record {
            None => true,
            Some(record) if record.state == crate::SpaceState::Removed => true,
            Some(record) => {
                let left = !arrives(&record, &admitted)
                    && is_member(ctx, space)?
                    && !members_of(ctx, space, admitted.recipient)?.contains(&device);
                let since = crate::acknowledgment::member_since(
                    ctx.tx,
                    space,
                    crate::chain::slot(ctx.tx, space, admitted.recipient, device)?,
                )?;
                left || let_in_again(&admitted, since)
                    || joined(ctx, space, (admitted.recipient, device), &admitted)?
            }
        };
        // While its exchange still waits for its word, that is about this admission.
        let asked = ctx
            .tx
            .get::<Sent>(SENT, &sent_key(space, admitted.recipient))?
            .is_some_and(|sent| sent.admitting_device() == Some(device));
        if over && !asked {
            ctx.tx.delete(ADMITTED, &key)?;
            ctx.tx.delete(SEALED_WELCOME, &key)?;
        }
    }
    Ok(())
}
/// What this device sent, by a space and a recipient or a part of that key.
fn kept_sent(ctx: &mut Ctx<'_>, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Sent)>> {
    let mut kept = Vec::new();
    for (key, mut sent) in ctx.tx.scan::<Sent>(SENT, prefix)? {
        let earlier = match sent.phase {
            Phase::Unheard(device) | Phase::Remove(device, _) => Some(device),
            _ => sent.admitting_device(),
        };
        // An admission by an earlier version, which did not write it down.
        if let Some(device) = earlier
            && !matches!(sent.phase, Phase::Commit { .. })
            && !ctx.tx.exists(
                ADMITTED,
                &admitted_key(sent.space, (sent.recipient, device)),
            )?
        {
            note_admission(ctx, &sent, device, None)?;
        }
        match &sent.phase {
            Phase::Unheard(_) => {
                ctx.tx.delete(SENT, &key)?;
                continue;
            }
            Phase::Remove(_, next) => {
                sent.phase = Phase::Close(next.clone());
                sent.joined |= sent.recipient != ctx.principal()?
                    && has_member(ctx, sent.space, sent.recipient)?;
                put_sent(ctx, &sent)?;
            }
            _ => {}
        }
        kept.push((key, sent));
    }
    Ok(kept)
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
fn unsupported(ctx: &Ctx<'_>) -> Result<Vec<(Timestamp, Outcome)>> {
    let mut recent: Vec<(Timestamp, Outcome)> = ctx
        .tx
        .get(crate::store::kind::SINGLETON, UNSUPPORTED)?
        .unwrap_or_default();
    recent.retain(|(until, _)| *until > ctx.now);
    Ok(recent)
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
/// A Welcome for the device that just left cannot answer a later invitation.
/// Keep the exchange until the removal succeeds: if it fails we still need
/// the device's signed reply, in particular a refusal to join.
pub(crate) fn left_before_return(
    ctx: &Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    roster: &[rtk_proto::DeviceCertificate],
) -> Result<()> {
    if let Some(sent) = ctx.tx.get::<Sent>(SENT, &sent_key(space, person))?
        && let Some(device) = sent.admitting_device()
        && !roster
            .iter()
            .any(|member| (member.principal, member.device) == (person, device))
        && permission::is_open(ctx, space, person, &sent.invitation)?
    {
        put_sent(ctx, &sent.at(Phase::Close(Next::Again)))?;
    }
    Ok(())
}
/// This device's person invites again while an exchange with an invitation that ended still has steps
/// to take. The yes counts from now, and goes with that exchange until the next one carries it.
fn invited_anew(ctx: &mut Ctx<'_>, sent: Sent, note: Option<String>) -> Result<Sent> {
    let (space, recipient) = (sent.space, sent.recipient);
    let members = members_of(ctx, space, recipient)?;
    let invitation = space::invite(ctx, space, recipient, note.clone())?;
    let inside = sent
        .admitting_device()
        .is_some_and(|device| members.contains(&device));
    let phase = if inside {
        // It may still be joining: the person's other devices are asked after that.
        sent.phase
    } else {
        Phase::Close(Next::Again)
    };
    let joined = if recipient == ctx.principal()? {
        sent.joined
    } else {
        has_member(ctx, space, recipient)?
    };
    Ok(Sent {
        reuse_direct: false,
        id: sent.id,
        linked: None,
        space,
        recipient,
        until: invitation.statement.expires,
        invitation: space::invitation_digest(&invitation)?,
        note,
        joined,
        phase,
        ended_by: None,
    })
}
/// Whether `principal` is in `space` with a device that did not refuse to be.
fn has_member(ctx: &mut Ctx<'_>, space: SpaceId, principal: PrincipalId) -> Result<bool> {
    let members = members_of(ctx, space, principal)?;
    if members.is_empty() {
        return Ok(false);
    }
    let unjoined = unjoined(ctx, space)?;
    let refused = |member: &DeviceId| {
        unjoined
            .iter()
            .any(|(of, held, no)| of == member && held.recipient == principal && *no)
    };
    Ok(!members.iter().all(refused))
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

/// How much `who` has sent in `space`, which only a device that joined can.
fn spoken(ctx: &Ctx<'_>, space: SpaceId, (person, device): PersonDevice) -> Result<u64> {
    let slot = crate::chain::slot(ctx.tx, space, person, device)?;
    Ok(crate::chain::load(ctx.tx, space, slot)?.map_or(0, |chain| chain.position))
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
                    crate::partner::check_home(&ctx.inner.trust, &facts.credential.statement)?;
                    crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?.partner()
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

    /// Include this newly linked computer in the note-to-self invitation (§6.11).
    /// Never replace an exchange already carrying another device's Welcome.
    pub async fn invite_linked_computer(&self, space: SpaceId, device: DeviceId) -> Result<()> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            if space::load(ctx.tx, space)?.policy.kind != crate::SpaceKind::Solo {
                return Err(Outcome::PolicyDenied.into());
            }
            if members_of(ctx, space, me)?.contains(&device) {
                return Ok(());
            }
            if let Some((_, sent)) = kept_sent(ctx, &sent_key(space, me))?.pop()
                && sent.open()
            {
                let mut targets = sent.linked.clone();
                if permission::is_open(ctx, space, me, &sent.invitation)? {
                    if let Some(devices) = &mut targets
                        && !devices.insert(device)
                    {
                        return Ok(());
                    }
                    permission::end(
                        ctx,
                        space,
                        permission::Which::Invitation(me, &sent.invitation),
                    )?;
                } else {
                    targets = Some(BTreeSet::from([device]));
                }
                let mut anew = invited_anew(ctx, sent, None)?;
                anew.linked = targets;
                return put_sent(ctx, &anew);
            }
            let invitation = space::invite(ctx, space, me, None)?;
            room_to_send(ctx)?;
            let mut sent = Sent::new(ctx, invitation, false)?;
            sent.linked = Some(BTreeSet::from([device]));
            put_sent(ctx, &sent)
        })
        .await
    }

    /// Invite `invitee` to the group `space` (§4.3). From here
    /// [`drive_introductions`](Self::drive_introductions) carries the invitation to its devices,
    /// waits for its consent, and admits what it answers. An open invitation to another member is not sent twice.
    /// Inviting oneself asks all eligible devices again, including ones linked since.
    pub async fn invite_member(
        &self,
        space: SpaceId,
        invitee: PrincipalId,
        note: Option<String>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let held = kept_sent(ctx, &sent_key(space, invitee))?.pop();
            if let Some((_, sent)) = held
                && !matches!(sent.phase, Phase::Done(_))
            {
                // An earlier Welcome may still await its acknowledgment. Repeating the
                // invitation during a new removal is a decision about the next stay.
                if let Some((_, ordered)) =
                    permission::open_until(ctx, space, invitee, &sent.invitation)?
                {
                    let record = space::load(ctx.tx, space)?;
                    let removal = space::removal_under_way(ctx, &record, invitee)?;
                    if invitee != ctx.principal()?
                        && sent.linked.is_none()
                        && (removal.is_none() || removal == ordered)
                    {
                        return Ok(());
                    }
                    permission::end(
                        ctx,
                        space,
                        permission::Which::Invitation(invitee, &sent.invitation),
                    )?;
                }
                let anew = invited_anew(ctx, sent, note)?;
                return put_sent(ctx, &anew);
            }
            let invitation = space::invite(ctx, space, invitee, note)?;
            room_to_send(ctx)?;
            // An invitation to oneself is for a device that is not in the space yet.
            let joined = invitee != ctx.principal()? && has_member(ctx, space, invitee)?;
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
        state: &std::path::Path,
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
        let identifier = rtk_kt::LookupIdentifier::Handle(name);
        let request = rtk_codec::to_vec(&identifier)?;
        let fetcher = crate::public_fetch::PublicFetcher::new(
            kt.network,
            state.to_owned(),
            self.inner.clock.clone(),
        )?
        .held_to(self.security_bounds().await?);
        let proof = crate::transparency::public_lookup(&fetcher, &kt.broker, request)
            .await?
            .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?;
        self.learn_principal(client, org, identifier, proof)
            .await
            .map_err(nowhere)?;
        self.resolve_known_handle(handle).await
    }

    /// Learn who the principal of `proof`, the log's answer about it, is: from the card one of its
    /// devices left at the broker, or at the one of the partner `org`.
    pub(crate) async fn learn_principal(
        &self,
        client: &BrokerClient,
        org: Option<OrgId>,
        identifier: rtk_kt::LookupIdentifier,
        proof: facts::KtProof,
    ) -> Result<()> {
        if proof.lookup.identifier != identifier {
            return Err(Outcome::SignatureInvalid.into());
        }
        let (principal, proof) = self
            .run(move |ctx| {
                let log = match org {
                    Some(org) => crate::partner::log_of(ctx.tx, &ctx.inner.trust, org)?,
                    None => crate::partner::OrgLog::own(&ctx.inner.trust),
                };
                let entry = log.lookup_entry(ctx, &proof)?;
                if let rtk_kt::LookupIdentifier::Principal(expected) = identifier
                    && entry.principal != expected
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                Ok((entry.principal, proof))
            })
            .await?;
        // Only a verified answer about the missing principal can settle a restore
        // without a card when every device has since been removed.
        if proof.of_principal() && proof.lookup.entry.devices.is_empty() {
            return Ok(());
        }
        let cards = cards_at(client, org, principal).await?;
        let mut facts = self
            .run_changed(move |ctx| {
                for (_, card) in cards.cards {
                    let card = rtk_codec::from_slice::<IntroductionCard>(&card)?;
                    if org.is_some_and(|home| home != card.principal.org()) {
                        return Err(Outcome::SignatureInvalid.into());
                    }
                    if verdict(accept_card(ctx, card, principal))?.is_ok() {
                        break;
                    }
                }
                facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::TargetUnavailable))
            })
            .await?;
        facts.kt.push(proof);
        self.record_principal(facts).await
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
            let held = kept_sent(ctx, &sent_key(space, recipient))?.pop();
            let sent = held
                .map(|(_, sent)| sent)
                .filter(|sent| sent.open() && !matches!(sent.phase, Phase::Close(Next::Forget)));
            let Some(sent) = sent else {
                // A direct invitation has no sent introduction. Other devices may have invited them too.
                if !is_member(ctx, space)? {
                    return Err(Outcome::NotFound.into());
                }
                return permission::end_elsewhere(ctx, space, recipient, false);
            };
            let phase = match sent.phase {
                Phase::Seal(_) | Phase::Submit(_) | Phase::Answer | Phase::Close(_) => {
                    Phase::Close(Next::Forget)
                }
                _ => return Err(Outcome::CasConflict.into()),
            };
            ctx.tx
                .delete(crate::store::kind::DIRECT_PROPOSAL, space.as_bytes())?;
            put_sent(ctx, &sent.at(phase))?;
            // Others may have invited them too, and whoever may end that means all of it.
            if !space::find(ctx.tx, space)?.is_some_and(|record| record.is_operational()) {
                return Ok(Withdrawn::Here);
            }
            permission::end_elsewhere(ctx, space, recipient, true)
        })
        .await
    }

    /// The introductions and invitations this device sent, until their window lapses, and whoever
    /// they brought into the space until it is known to have joined or is out.
    pub async fn sent_introductions(&self) -> Result<Vec<SentIntroduction>> {
        self.run(move |ctx| {
            let mut items = Vec::new();
            for (_, sent) in kept_sent(ctx, &[])? {
                if sent.until > ctx.now
                    && let Some(status) = sent.status(ctx)?
                {
                    // The space can show a new member before this exchange has gone on.
                    let mut unheard = Vec::new();
                    if let Phase::Commit { device, .. } = sent.phase {
                        unheard = members_of(ctx, sent.space, sent.recipient)?;
                        unheard.retain(|member| *member == device);
                    }
                    items.push(SentIntroduction {
                        direct: false,
                        admissions: BTreeMap::new(),
                        reuse_direct: sent.reuse_direct,
                        space: sent.space,
                        recipient: sent.recipient,
                        until: sent.until,
                        ended_by: sent
                            .ended_by
                            .filter(|_| matches!(status, IntroductionStatus::Ended(_))),
                        status,
                        submitted: !matches!(sent.phase, Phase::Seal(_) | Phase::Submit(_)),
                        unheard,
                        refused: Vec::new(),
                    });
                }
            }
            for space in admitted_spaces(ctx)? {
                for (device, admitted, refused) in unjoined(ctx, space)? {
                    if admitted.observer && !refused {
                        continue;
                    }
                    let recipient = admitted.recipient;
                    let of = |item: &SentIntroduction| (item.space, item.recipient);
                    let known = items.iter().position(|item| of(item) == (space, recipient));
                    let index = known.unwrap_or_else(|| {
                        items.push(SentIntroduction {
                            direct: false,
                            admissions: BTreeMap::new(),
                            reuse_direct: false,
                            space,
                            recipient,
                            until: admitted.until,
                            status: match refused {
                                true => {
                                    IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy)
                                }
                                false => IntroductionStatus::Accepted,
                            },
                            submitted: true,
                            ended_by: None,
                            unheard: Vec::new(),
                            refused: Vec::new(),
                        });
                        items.len() - 1
                    });
                    match refused {
                        true => items[index].refused.push(device),
                        false if items[index].unheard.contains(&device) => {}
                        false => items[index].unheard.push(device),
                    }
                }
            }
            for item in &mut items {
                if let Some(record) = space::find(ctx.tx, item.space)? {
                    item.direct = space::direct_peer(&record, ctx.principal()?).is_some();
                    for &device in item.unheard.iter().chain(&item.refused) {
                        item.admissions
                            .insert(device, space::seen_since(ctx.tx, &record, device)?);
                    }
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
            if let Err(mut error) = self.receive_introduction(client, kt, summary).await {
                // What a clock that is wrong makes of it ends nothing.
                if !waits(&error) && self.clock_difference().is_some() {
                    error = SdkError::ClocksApart;
                }
                if !waits(&error)
                    && let Err(error) = self
                        .drop_introduction(client, summary, error.outcome())
                        .await
                {
                    failure.get_or_insert(error);
                }
                failure.get_or_insert(error);
            }
        }
        if let Err(error) = self.invite_linked_devices(client).await {
            failure.get_or_insert(error);
        }
        let sent = self
            .run(|ctx| {
                let mut open = Vec::new();
                for (key, sent) in kept_sent(ctx, &[])? {
                    if sent.until <= ctx.now && !sent.admitting() {
                        ctx.tx.delete(SENT, &key)?;
                        ctx.tx
                            .delete(crate::store::kind::DIRECT_PROPOSAL, sent.space.as_bytes())?;
                    } else if sent.open() {
                        open.push(sent);
                    }
                }
                settle_admissions(ctx)?;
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
                        let ends = !waits(&error) && !matches!(sent.phase, Phase::Close(_));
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
        if let Err(error) = self.publish_refusals(client).await {
            failure.get_or_insert(error);
        }
        if let Err(error) = self.remove_refused(client).await {
            failure.get_or_insert(error);
        }
        failure.map_or(Ok(()), Err)
    }

    /// §4.3, §6.11. The principal's own endpoint asks a linked device
    /// about existing conversations. A controller-only device has no card.
    async fn invite_linked_devices(&self, client: &BrokerClient) -> Result<()> {
        let Some(me) = self
            .run(|ctx| {
                let me = ctx.principal()?;
                let Some(own) = facts::load(ctx.tx, me)? else {
                    return Ok(None);
                };
                if !own
                    .chain
                    .iter()
                    .any(|entry| entry.certificate.statement.device != ctx.inner.device)
                    || crate::identity_journal::withholds_high_risk(ctx, me, ctx.inner.device)?
                    || !space::all(ctx.tx)?
                        .iter()
                        .any(|r| r.is_operational() && r.paired_at.is_some())
                {
                    return Ok(None);
                }
                Ok(Some(me))
            })
            .await?
        else {
            return Ok(());
        };
        let cards = cards_at(client, None, me).await?;
        self.run(move |ctx| {
            let Some(own) = facts::load(ctx.tx, me)? else {
                return Ok(());
            };
            let mut linked = Vec::new();
            for (device, _) in cards.cards {
                if device == ctx.inner.device {
                    continue;
                }
                let Some(entry) = own.entry(device) else {
                    continue;
                };
                let cert = &entry.certificate.statement;
                if cert.key_custody == rtk_types::KeyCustody::PrincipalHeld
                    && !matches!(cert.admitted_by, rtk_proto::Admitter::RecoverySigner(_))
                    && facts::is_active(ctx, me, device)?
                    && current_device(ctx, me, device)?
                    && !crate::identity_journal::withholds_high_risk(ctx, me, device)?
                {
                    linked.push(device);
                }
            }
            if linked.is_empty() {
                return Ok(());
            }
            for record in space::all(ctx.tx)? {
                let space = record.space;
                let Some(peer) = space::direct_peer(&record, me) else {
                    continue;
                };
                if !record.is_operational()
                    || record.paired_at.is_none()
                    || record.pending_commit.is_some()
                    || ctx
                        .tx
                        .get::<Sent>(SENT, &sent_key(space, me))?
                        .is_some_and(|s| s.open())
                    || space::removal_under_way(ctx, &record, me)?.is_some()
                {
                    continue;
                }
                let roster = space::roster(ctx, space)?;
                if !roster.iter().any(|m| m.principal == peer) {
                    continue;
                }
                // The lowest device asks first. Others wait for the Add.
                let ours: BTreeSet<_> = roster
                    .iter()
                    .filter(|m| m.principal == me)
                    .map(|m| m.device)
                    .collect();
                for &device in &linked {
                    let key = admitted_key(space, (me, device));
                    if ours.contains(&device)
                        || ctx.tx.exists(ASKED_DEVICE, &key)?
                        || crate::removal::has_departed(
                            ctx.tx,
                            space,
                            crate::chain::slot(ctx.tx, space, me, device)?,
                        )?
                    {
                        ctx.tx.delete(LINK_WAIT, &key)?;
                        continue;
                    }
                    if ours.first() != Some(&ctx.inner.device) {
                        let Some(start) = ctx.tx.get::<Timestamp>(LINK_WAIT, &key)? else {
                            ctx.tx.put(LINK_WAIT, &key, &ctx.now)?;
                            continue;
                        };
                        if ctx.now.saturating_since(start) < HEAD_START {
                            continue;
                        }
                        rtk_env::log::note!(
                            Info,
                            rtk_env::log::Step::Introductions,
                            "no Add arrived during the first member device's turn",
                            space,
                            device
                        );
                    }
                    if let Err(error) = room_to_send(ctx) {
                        if error.outcome() == Outcome::Overloaded {
                            return Ok(());
                        }
                        return Err(error);
                    }
                    let invitation = space::invite(ctx, space, me, None)?;
                    let mut sent = Sent::new(ctx, invitation, false)?;
                    sent.linked = Some(BTreeSet::from([device]));
                    put_sent(ctx, &sent)?;
                    ctx.tx.delete(LINK_WAIT, &key)?;
                    ctx.tx.put(ASKED_DEVICE, &key, &())?;
                    break;
                }
            }
            Ok(())
        })
        .await
    }

    /// Whether the broker has this device's card, so that strangers can introduce themselves to it.
    pub async fn takes_introductions(&self) -> Result<bool> {
        self.run(|ctx| ctx.tx.exists(crate::store::kind::SINGLETON, PUBLISHED))
            .await
    }

    async fn publish_introduction_card(&self, client: &BrokerClient) -> Result<()> {
        let session = client.session();
        let due = self
            .run(move |ctx| {
                let card = rtk_codec::to_vec(&own_card(ctx)?)?;
                let digest = rtk_crypto::sha256(&card);
                let published: Option<([u8; 32], Timestamp)> =
                    ctx.tx.get(crate::store::kind::SINGLETON, PUBLISHED)?;
                let published_in: Option<Option<rtk_proto::SessionId>> =
                    ctx.tx.get(crate::store::kind::SINGLETON, PUBLISHED_IN)?;
                Ok(published
                    .is_none_or(|(held, at)| {
                        held != digest
                            || published_in != Some(session)
                            || ctx.now.saturating_since(at) >= REPUBLISH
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
                .put(crate::store::kind::SINGLETON, PUBLISHED_IN, &session)?;
            ctx.tx
                .put(crate::store::kind::SINGLETON, PUBLISHED, &(digest, ctx.now))
        })
        .await
    }

    /// Distinct recent requirements this device could not meet (§23.4). No sender,
    /// space, or content of the invitation is kept in this diagnostic.
    pub async fn unsupported_invitations(&self) -> Result<Vec<Outcome>> {
        self.run(|ctx| {
            Ok(unsupported(ctx)?
                .into_iter()
                .map(|(_, outcome)| outcome)
                .collect())
        })
        .await
    }

    /// Be done with an introduction this device cannot take. It ends at the broker too, and gives up
    /// its place there, where nobody could take it (`malformed`), or no other device of this principal
    /// may: this one answered it, or was the only one asked. Otherwise another device may hold it
    /// for its controller, who has not decided.
    async fn drop_introduction(
        &self,
        client: &BrokerClient,
        summary: IntroductionSummary,
        outcome: Outcome,
    ) -> Result<()> {
        let id = summary.id;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Introductions,
            "introduction dropped",
            sender = summary.sender,
            outcome
        );
        let hopeless = outcome == Outcome::Malformed;
        let (me, answered) = self
            .run(move |ctx| {
                // Commit before End can make the sealed invitation unavailable. A
                // retry of End must not fill the diagnostic with duplicate entries.
                if matches!(
                    outcome,
                    Outcome::UnsupportedRequirement { .. } | Outcome::CapabilityWithdrawn { .. }
                ) {
                    let mut recent = unsupported(ctx)?;
                    recent.retain(|(_, held)| *held != outcome);
                    recent.insert(
                        0,
                        (
                            ctx.now.saturating_add(ctx.operational()?.airlock_window),
                            outcome,
                        ),
                    );
                    recent.truncate(128);
                    ctx.tx
                        .put(crate::store::kind::SINGLETON, UNSUPPORTED, &recent)?;
                }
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
                    (Err(error), Some(kt))
                        if matches!(
                            error.outcome(),
                            Outcome::NotAdmitted | Outcome::PolicyInputStale
                        ) =>
                    {
                        let (_, proof) = self.proof_of_stranger(kt, sender).await?;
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
                let joined = self.join_by(client, kt, (id, sender), asked, bytes).await?;
                match joined {
                    true => submit(IntroductionStep::Joined).await?,
                    // It was discarded unprocessed, and the inviter is asked to remove this device
                    // (§4.3).
                    false => {
                        rtk_env::log::note!(
                            Info,
                            rtk_env::log::Step::Introductions,
                            "Welcome refused",
                            space = asked.space,
                            sender
                        );
                        let refusal = self
                            .run(move |ctx| {
                                let to = [(asked.device, asked.key)].into();
                                let refusal = WelcomeRefusal {
                                    introduction: id,
                                    space: asked.space,
                                    device: ctx.inner.device,
                                };
                                let refusal = Signed::sign(refusal, ctx.inner.keys().signing())?;
                                let refusal = JoinHandoff::Refused(refusal);
                                let refusal = seal(ctx, id, sender, &to, refusal)?;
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

    /// Join by the Welcome that `sender` answered `asked` with. `false` where a rule of this
    /// device's controller forbids that ([`space::rules_out`]) or a member of that epoch is no
    /// longer admitted by the log (§4.3). Whatever else stands against the Welcome can be this
    /// machine's clock, the log, somebody's card or a message on its way, and may pass. The device
    /// then tries again until the exchange lapses, and its inviter is told that it is not known to
    /// have joined.
    async fn join_by(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        (id, sender): (IntroductionId, PrincipalId),
        asked: Asked,
        bytes: ByteBuf,
    ) -> Result<bool> {
        // It joined, and its word of that was lost.
        if self.run(move |ctx| is_member(ctx, asked.space)).await? {
            return Ok(true);
        }
        let mut clocks_apart = self.clock_difference().is_some();
        let joined = async {
            let (_, _, handoff) = self
                .run_changed(move |ctx| open(ctx, id, sender, &bytes, None))
                .await?;
            let JoinHandoff::Welcome(welcome) = handoff else {
                return Err(Outcome::Malformed.into());
            };
            clocks_apart |= (welcome.commit.statement.delivered_at).is_ahead_of(self.now());
            if space::invitation_digest(&welcome.invitation)? != asked.invitation {
                return Err(Outcome::PolicyDenied.into());
            }
            let (welcome, ruled_out) = self
                .run_changed(move |ctx| {
                    let ruled_out = space::rules_out(ctx, &welcome)?;
                    Ok((welcome, ruled_out))
                })
                .await?;
            if ruled_out && !clocks_apart {
                self.run_changed(move |ctx| refuse_welcome(ctx, &welcome))
                    .await?;
                return Ok(false);
            }
            if let Err(error) = self.meet_members(&welcome, client, kt).await {
                if error.outcome() != Outcome::NotAdmitted || clocks_apart {
                    return Err(error);
                }
                self.run_changed(move |ctx| refuse_welcome(ctx, &welcome))
                    .await?;
                return Ok(false);
            }
            self.run_changed(move |ctx| {
                // Somebody else may have brought it in meanwhile.
                if !is_member(ctx, asked.space)? {
                    space::accept_welcome(ctx, welcome)?;
                }
                Ok(true)
            })
            .await
        }
        .await;
        joined.map_err(|error| {
            if waits(&error) {
                return error;
            }
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Introductions,
                "a Welcome cannot be taken now",
                space = asked.space,
                outcome = error.outcome()
            );
            match clocks_apart {
                true => SdkError::ClocksApart,
                false => Outcome::PolicyInputStale.into(),
            }
        })
    }

    /// Take the next step of what this device sent. Returns what it is now when that lets another
    /// step follow at once, and `None` while it waits for the other side.
    async fn advance_introduction(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        sent: Sent,
    ) -> Result<Option<Sent>> {
        let (id, space, recipient) = (sent.id, sent.space, sent.recipient);
        let org = self.homed_at(recipient).await?;
        let submit = async |step| submit(client, org, recipient, id, step).await;
        // Decide before reading cards. An old roster can show every device
        // inside, or just some of them. Neither answers a later invitation.
        let invitation = sent.invitation;
        let sealing = matches!(sent.phase, Phase::Seal(_));
        let (own, waiting) = self
            .run(move |ctx| {
                Ok((
                    recipient == ctx.principal()?,
                    permission::waits_for_removal(ctx, space, recipient, &invitation)?,
                ))
            })
            .await?;
        if waiting {
            return Ok(None);
        }
        // Another member brought the recipient in meanwhile.
        let brought_in = match sent.phase {
            _ if sent.joined => false,
            Phase::Seal(_) | Phase::Submit(_) | Phase::Answer if own => {
                if let Some(targets) = sent.linked.clone() {
                    self.run(move |ctx| {
                        let members = members_of(ctx, space, recipient)?;
                        Ok(targets.iter().all(|target| members.contains(target)))
                    })
                    .await?
                } else {
                    !sealing && !self.own_device_outside(space, recipient, None).await?
                }
            }
            Phase::Seal(_) | Phase::Submit(_) | Phase::Answer if !own => {
                self.run(move |ctx| has_member(ctx, space, recipient))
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
        let asks = sealing || matches!(sent.phase, Phase::Submit(_) | Phase::Answer);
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
            Phase::Done(_) | Phase::Unheard(_) | Phase::Remove(..) => return Ok(None),
            Phase::Seal(invitation) => {
                let keys = self
                    .introduction_keys(client, kt, space, recipient, sent.linked.clone())
                    .await?;
                match keys {
                    Some(keys) => {
                        let invitation = (**invitation).clone();
                        let sealed = self
                            .run(move |ctx| {
                                let statement = &invitation.statement;
                                // The two people of a direct space introduce themselves.
                                let cards = match statement.group.membership {
                                    rtk_mls::MembershipLock::Pair(..) if !own => Vec::new(),
                                    _ => identity_card::for_invitation(ctx, statement)?,
                                };
                                let handoff = JoinHandoff::Invitation(invitation, cards);
                                seal(ctx, id, recipient, &keys, handoff)
                            })
                            .await?;
                        Phase::Submit(sealed)
                    }
                    // This person's new device has shown no card yet: it was just linked, or is off.
                    None if self
                        .own_device_outside(space, recipient, sent.linked.clone())
                        .await? =>
                    {
                        return Ok(None);
                    }
                    None if sent.linked.is_some() && !sent.joined => {
                        return Err(Outcome::NotAdmitted.into());
                    }
                    // One that refused is still being taken out, and is asked after that.
                    None if self.refused_inside(space, recipient).await? => return Ok(None),
                    // Every device it has here is in.
                    None if own
                        || (sent.joined
                            && self
                                .run(move |ctx| has_member(ctx, space, recipient))
                                .await?) =>
                    {
                        Phase::Done(IntroductionStatus::Accepted)
                    }
                    None => return Err(Outcome::PolicyInputStale.into()),
                }
            }
            Phase::Submit(bytes) => {
                let mut submitted = submit(IntroductionStep::Introduce(bytes.clone())).await;
                // Disclose the shared space to the recipient home and its sequencer only
                // if needed. The invitation itself stays sealed. A new direct
                // conversation still requires contact consent (§6.11).
                if matches!(&submitted, Err(e) if e.outcome() == Outcome::DeclinedByRecipientPolicy)
                    && let Some((shared_space, sequencer)) = self
                        .run(move |ctx| {
                            if !space::find(ctx.tx, space)?
                                .is_some_and(|record| record.policy.kind == crate::SpaceKind::Group)
                            {
                                return Ok(None);
                            }
                            let tx = ctx.tx;
                            if let Some(id) = space::shared_space(ctx, recipient, |id| {
                                Ok(crate::sequencer::partner(tx, id)?.map(|p| p.org) == org)
                            })? {
                                return Ok(Some((id, None)));
                            }
                            let Some(id) = space::shared_space(ctx, recipient, |_| Ok(true))?
                            else {
                                return Ok(None);
                            };
                            Ok(Some((id, Some(crate::sequencer::id(ctx, id)?))))
                        })
                        .await?
                {
                    let sealed = bytes.clone();
                    submitted = submit(match sequencer {
                        None => IntroductionStep::FromMember {
                            shared_space,
                            sealed,
                        },
                        Some(sequencer) => IntroductionStep::FromPartnerSpace {
                            shared_space,
                            sequencer,
                            sealed,
                        },
                    })
                    .await;
                }
                match submitted {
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
                    if !own && !sent.joined && self.is_direct(space).await? {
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
                        let at = match status {
                            crate::OutboxStatus::Accepted { seq } => Some(seq),
                            _ => None,
                        };
                        let held = sent.clone();
                        self.run_changed(move |ctx| note_admission(ctx, &held, device, at))
                            .await?;
                        let welcome = self.welcome(pending).await?;
                        let sealed = self
                            .run(move |ctx| {
                                let to = [(device, key)].into();
                                let seq = welcome.commit.statement.seq;
                                let portable = if welcome.stored.is_some() {
                                    let full =
                                        crate::identity_card::portable(ctx, welcome.clone())?;
                                    Some(seal(ctx, id, recipient, &to, JoinHandoff::Welcome(full))?)
                                } else {
                                    None
                                };
                                let sealed =
                                    seal(ctx, id, recipient, &to, JoinHandoff::Welcome(welcome))?;
                                ctx.tx.put(
                                    SEALED_WELCOME,
                                    &admitted_key(space, (recipient, device)),
                                    &(seq, id, portable.as_ref().unwrap_or(&sealed)),
                                )?;
                                Ok(sealed)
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
                // The recipient ended it. That is the broker's word and not the device's, so the
                // device stays until a person removes it.
                Err(error) if error.outcome() == Outcome::PolicyDenied => {
                    Phase::Done(sent.ended(Outcome::DeclinedByRecipientPolicy))
                }
                // It lapsed. Whether the recipient had the Welcome before is not known any more.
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
                let others = Sent {
                    joined: true,
                    ..sent.clone()
                };
                let content = match read(client, org, recipient, id).await {
                    // It lapsed there, and nothing is heard of this device in it any more. The
                    // person's others can be asked all the same.
                    Err(error) if error.outcome() == Outcome::NotFound => {
                        return self.ask_again(others).await;
                    }
                    content => content?,
                };
                if content.joined {
                    self.run_changed(move |ctx| {
                        note_word(ctx, space, (recipient, device), Word::Joined)
                    })
                    .await?;
                    // It is in. Its other devices are asked next, where the space takes more.
                    return self.ask_again(others).await;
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
                        match handoff {
                            JoinHandoff::Refused(refusal) if from == device => {
                                let expected = WelcomeRefusal {
                                    introduction: id,
                                    space,
                                    device,
                                };
                                let trust = &ctx.inner.trust;
                                let key =
                                    facts::device_key(ctx.tx, ctx.now, trust, recipient, device)?;
                                refusal.verify(&key)?;
                                if refusal.statement != expected {
                                    return Ok(false);
                                }
                                note_word(ctx, space, (recipient, device), Word::Refused)?;
                                Ok(true)
                            }
                            // An earlier version did not sign it, and whoever carried it could have
                            // written it: it ends the exchange and removes nobody.
                            JoinHandoff::Declined => Ok(from == device),
                            _ => Ok(false),
                        }
                    })
                    .await?;
                if !refused {
                    return Err(Outcome::Malformed.into());
                }
                Phase::Close(Next::Report(sent.ended(Outcome::DeclinedByRecipientPolicy)))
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
            // Each side brings its own devices into a pair. Only the
            // invitation that brought this device in has been answered.
            if sent.joined
                && held.invitation == sent.invitation
                && space::find(ctx.tx, space)?.is_some_and(|record| {
                    matches!(record.group.membership, rtk_mls::MembershipLock::Pair(..))
                })
            {
                let next = sent.at(Phase::Done(IntroductionStatus::Accepted));
                put_sent(ctx, &next)?;
                return Ok(Some(next));
            }
            let (note, asked) = (held.note, held.invitation);
            let joined = if asked == sent.invitation {
                sent.joined
            } else {
                held.joined
            };
            let next = match verdict(space::invite_again(ctx, space, recipient, note, &asked))? {
                Ok(invitation) => Sent {
                    linked: held.linked,
                    ..Sent::new(ctx, invitation, joined)?
                },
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
        if sent
            .linked
            .as_ref()
            .is_some_and(|targets| !targets.contains(&device))
            || space::invitation_digest(&offer.invitation)? != sent.invitation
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
                let next = sent.at(Phase::Commit {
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

    /// Remove the devices that signed that they did not join after this one had added them (§4.3), and
    /// nobody else. Whatever refuses a removal, the next pass tries it again.
    pub(crate) async fn remove_refused(&self, client: &BrokerClient) -> Result<()> {
        let refused = self
            .run(|ctx| {
                let mut refused = Vec::new();
                for space in admitted_spaces(ctx)? {
                    let unjoined = unjoined(ctx, space)?.into_iter();
                    refused.extend(
                        unjoined
                            .filter(|of| of.2)
                            .map(|of| (space, (of.1.recipient, of.0))),
                    );
                }
                Ok(refused)
            })
            .await?;
        let mut failure = None;
        for (space, who) in refused {
            match self.remove_one_refused(client, space, who).await {
                // This device may invite but not remove. Whoever may has to do it, and the sender
                // is told so until then.
                Err(error) if error.outcome() == Outcome::PolicyDenied => {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Admission,
                        "a device that refused to join stays in the space until an administrator removes it",
                        space,
                        principal = who.0,
                        device = who.1
                    );
                }
                Err(error) => {
                    failure.get_or_insert(error);
                }
                Ok(()) => {}
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn remove_one_refused(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        (recipient, device): PersonDevice,
    ) -> Result<()> {
        let commit = self
            .run_changed(move |ctx| {
                let refused = unjoined(ctx, space)?
                    .into_iter()
                    .any(|(of, held, refused)| {
                        of == device && held.recipient == recipient && refused
                    });
                if !refused {
                    return Ok(None);
                }
                let commit = crate::space_management::queue_removal(ctx, space, recipient, device)?;
                // An invitation that was made since stands: it is for after this removal.
                let sent = ctx.tx.get::<Sent>(SENT, &sent_key(space, recipient))?;
                if let Some(sent) = sent {
                    permission::order(ctx, space, recipient, &sent.invitation, commit)?;
                }
                Ok(Some(commit))
            })
            .await?;
        if let Some(commit) = commit {
            client.flush();
            self.commit_native_change(client, commit).await?;
        }
        Ok(())
    }

    /// Whether a device of `recipient` that refused to join is in `space` still.
    async fn refused_inside(&self, space: SpaceId, recipient: PrincipalId) -> Result<bool> {
        self.run(move |ctx| {
            let unjoined = unjoined(ctx, space)?;
            let refused =
                |(_, admitted, no): &(_, Admitted, bool)| *no && admitted.recipient == recipient;
            Ok(unjoined.iter().any(refused))
        })
        .await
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
            let overtaken = matches!(held.phase, Phase::Close(Next::Forget | Next::Again));
            if held.id != sent.id || held.invitation != sent.invitation || overtaken {
                return Ok(Some(held));
            }
            let sent = Sent {
                ended_by: held.ended_by,
                ..sent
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
        linked: Option<BTreeSet<DeviceId>>,
    ) -> Result<Option<BTreeMap<DeviceId, X25519Public>>> {
        let known = self
            .run(move |ctx| Ok(facts::load(ctx.tx, recipient)?.is_some()))
            .await?;
        let org = match kt {
            // Of somebody never met, only a log tells whose they are.
            Some(kt) if !known => match self.proof_of_stranger(kt, recipient).await {
                Ok((log, _)) => log.partner(),
                // A deployment with no partners can introduce its own members
                // through their signed cards even before the first lookup.
                Err(SdkError::Outcome(Outcome::NotAdmitted)) => None,
                Err(error) => return Err(error),
            },
            None if !known
                && self
                    .run(|ctx| Ok(!crate::partner::orgs(ctx.tx)?.is_empty()))
                    .await? =>
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            _ => self.homed_at(recipient).await?,
        };
        let cards = cards_at(client, org, recipient).await?;
        let outside: Vec<_> = self
            .run(move |ctx| {
                let members = members_of(ctx, space, recipient)?;
                let mut outside = Vec::new();
                for (device, card) in cards.cards {
                    if linked
                        .as_ref()
                        .is_none_or(|targets| targets.contains(&device))
                        && !members.contains(&device)
                        && may_enter(ctx, space, recipient, device)?
                    {
                        outside.push((device, card));
                    }
                }
                Ok(outside)
            })
            .await?;
        // Nothing to learn, which wakes nobody who waits for a change.
        if outside.is_empty() {
            // Test scheduling only. Let the receiver apply a committed leave
            // after the roster read, before this caller uses its result.
            #[cfg(feature = "test-support")]
            if rtk_env::failpoints::eval("introduction.hold_empty_roster").is_err() {
                rtk_env::failpoints::set(
                    "introduction.read_empty_roster",
                    rtk_env::failpoints::Action::Error,
                );
                while rtk_env::failpoints::eval("introduction.hold_empty_roster").is_err() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }
            return Ok(None);
        }
        let keys = self
            .run_changed(move |ctx| {
                let mut keys = BTreeMap::new();
                let mut mismatch = false;
                for (device, card) in outside {
                    let accepted = verdict(
                        rtk_codec::from_slice::<IntroductionCard>(&card)
                            .map_err(SdkError::from)
                            .and_then(|card| {
                                if org.is_some_and(|home| home != card.principal.org()) {
                                    return Err(Outcome::SignatureInvalid.into());
                                }
                                accept_card(ctx, card, recipient)
                            }),
                    )?;
                    match accepted {
                        Ok((signed, key)) if signed == device => {
                            keys.insert(device, key);
                        }
                        Err(Outcome::SignatureInvalid) => mismatch = true,
                        refused => rtk_env::log::note!(
                            Refused,
                            rtk_env::log::Step::Introductions,
                            "introduction card not taken",
                            device,
                            other_device = refused.is_ok(),
                            outcome = refused.err()
                        ),
                    }
                }
                if mismatch && keys.is_empty() {
                    return Err(Outcome::SignatureInvalid.into());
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
    async fn own_device_outside(
        &self,
        space: SpaceId,
        recipient: PrincipalId,
        linked: Option<BTreeSet<DeviceId>>,
    ) -> Result<bool> {
        self.run(move |ctx| {
            if recipient != ctx.principal()? {
                return Ok(false);
            }
            let members = members_of(ctx, space, recipient)?;
            let facts = facts::load(ctx.tx, recipient)?;
            for entry in facts.iter().flat_map(|facts| &facts.chain) {
                let device = entry.certificate.statement.device;
                if linked
                    .as_ref()
                    .is_none_or(|targets| targets.contains(&device))
                    && !members.contains(&device)
                    && facts::is_active(ctx, recipient, device)?
                {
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
        sender: Some(sender),
    };
    // Either another member brought this device in meanwhile, and the sender ends this once it sees
    // that in the space, or this device has yet to learn that it was removed. Both settle later.
    if is_member(ctx, asked.space)? {
        return Ok(Decided::Waits);
    }
    // Two ordinary opens crossed on the wire. Both sides prefer the same
    // proposal, independently of arrival order. Never cancel an admission
    // already underway, and never treat opening a DM as consent to join one.
    if statement.reuse_direct
        && sender != own
        && statement.invitee == own
        && matches!(statement.group.membership, rtk_mls::MembershipLock::Pair(a,b)
            if a == sender && b == own)
    {
        for (_, sent) in kept_sent(ctx, &[])? {
            if sent.recipient != sender
                || !sent.reuse_direct
                || sent.until <= ctx.now
                || !matches!(
                    sent.phase,
                    Phase::Seal(_) | Phase::Submit(_) | Phase::Answer
                )
            {
                continue;
            }
            if own < sender {
                // Let the other side close its own proposal upon receipt of
                // ours. Ending it here would look like a refusal there.
                return Ok(Decided::Waits);
            }
            space::verify_invitation(ctx, &invitation)?;
            let ended = Next::Report(IntroductionStatus::Ended(Outcome::NotAdmitted));
            put_sent(ctx, &sent.at(Phase::Close(ended)))?;
        }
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
