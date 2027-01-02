//! Drop boxes on the endpoint (PRD §13.5, §13.8): the receiver that screens deposits into its
//! space as `external` messages, the hand-off for secret deposits, and the poster's side.
//!
//! The receiving endpoint is the creator or a named member that signed a scoped offer. It asks the broker what waits on its boxes
//! ([`rtk_links::deposits`]), opens a plain deposit with the receiver key it kept, applies the
//! creator's own authority and consent, and accepts it. Once the broker answers that the link was
//! redeemed (so a deposit never reaches the space without its receipt), the message is an
//! ordinary send of this endpoint, reported back when it is sequenced. Until then the deposit has
//! no place in the outbox, so nothing about it can keep the creator's own sends waiting.
//!
//! A secret deposit is never opened here: [`BrokerClient::secret_deposits`] hands it to the
//! endpoint's custodian, and [`BrokerClient::take_secret_deposit`] accepts it once the custodian
//! holds it.
use super::{
    RECORD, Saved, WRAP_INFO, mapped, open::DropBoxInfo, private_get, private_put, saved,
    semantic_declaration, serving_cause,
};
use crate::endpoint::Ctx;
use crate::keys::{SealedLocal, open_local, seal_local};
use crate::{BrokerClient, Compose, Endpoint, IdentityCard, Result, SdkError};
use rtk_env::log::{Step, note};
use rtk_links::{
    LinkVerb,
    deposits::{
        self, DepositAccept, DepositFetch, DepositHead, DepositLanded, DepositPoll, DepositReject,
        DepositResult, DepositTask,
    },
    dropbox::{Deposit, DepositAcceptance, DepositorAuthorization, poster},
    machine::{Declaration, DropReceiver},
};
use rtk_proto::{DeviceCertificate, Payload, Signed};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const OFFER: &str = "link-drop-offer";
const RECEIVING: &str = "link-drop-receiving";

/// A member's offer to receive one box (§13.5). No private key leaves this device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropOffer {
    pub link: LinkId,
    pub space: SpaceId,
    pub creator: PrincipalId,
    pub device: DeviceId,
    pub level: LinkLevel,
    pub expiry: Timestamp,
    pub uses: u32,
    pub receiver: DropReceiver,
}

impl rtk_proto::Statement for DropOffer {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.link.drop-offer/1", rtk_crypto::KeyClass::Device)
    }
}

impl Endpoint {
    /// Prepare a receiver on the agent before another member declares the box.
    /// A secret intake supplies the age recipient produced by this agent's custodian.
    pub async fn offer_drop_box(
        &self,
        space: SpaceId,
        creator: PrincipalId,
        level: LinkLevel,
        expiry: Timestamp,
        uses: u32,
        custodian: Option<String>,
    ) -> Result<Signed<DropOffer>> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            if creator == me
                || expiry <= ctx.now
                || !(1..=super::MAX_DROP_USES).contains(&uses)
                || level == LinkLevel::L0
                || (level == LinkLevel::L3 && custodian.is_some())
                || !crate::space::roster(ctx, space)?
                    .iter()
                    .any(|m| m.principal == creator)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let mut live = 0;
            for (id, offer) in ctx.tx.scan::<DropOffer>(OFFER, &[])? {
                if offer.expiry <= ctx.now {
                    ctx.tx.delete(OFFER, &id)?;
                    ctx.tx.delete(RECEIVER_KEY, &id)?;
                    ctx.tx.delete(RECEIVING, &id)?;
                } else {
                    live += 1;
                }
            }
            if live >= super::MAX_LINKS {
                return Err(Outcome::Overloaded.into());
            }
            let link = LinkId::from_bytes(ctx.random());
            let receiver = match custodian {
                Some(age_recipient) => DropReceiver {
                    principal: me,
                    age_recipient,
                    secret: true,
                },
                None => new_receiver(ctx, link)?,
            };
            let offer = DropOffer {
                link,
                space,
                creator,
                device: ctx.inner.device,
                level,
                expiry,
                uses,
                receiver,
            };
            ctx.tx.put(OFFER, link.as_bytes(), &offer)?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Disclosure,
                "prepared a receiving key for another member to declare a drop box",
                space,
                level,
                creator,
                expiry
            );
            Ok(Signed::sign(offer, ctx.inner.keys().signing())?)
        })
        .await
    }
}

pub(super) fn named_receiver(
    ctx: &mut Ctx<'_>,
    input: &super::LinkCreate,
) -> Result<Option<(LinkId, DropReceiver)>> {
    let Some(drop) = &input.drop else {
        return Ok(None);
    };
    let Some(signed) = &drop.offer else {
        return Ok(None);
    };
    let o = &signed.statement;
    if drop.secret_receiver.is_some()
        || o.space != input.space
        || o.creator != ctx.principal()?
        || o.expiry != input.expiry
        || o.uses != drop.uses
        || o.level != input.level
        || o.receiver.principal == o.creator
        || ctx.tx.exists(RECORD, o.link.as_bytes())?
        || ctx.tx.exists(super::DECLARED, o.link.as_bytes())?
        || !crate::space::roster(ctx, o.space)?
            .iter()
            .any(|m| m.device == o.device && m.principal == o.receiver.principal)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    signed.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        o.receiver.principal,
        o.device,
    )?)?;
    Ok(Some((o.link, o.receiver.clone())))
}

/// Only an authenticated MLS declaration can put a box on a receiving endpoint's poll list.
pub(crate) fn declared(ctx: &Ctx<'_>, d: &Declaration) -> Result<()> {
    if d.verb != LinkVerb::Post {
        return Ok(());
    }
    let Some(o) = ctx.tx.get::<DropOffer>(OFFER, d.link.as_bytes())? else {
        return Ok(());
    };
    if d.space == o.space
        && d.creator == o.creator
        && d.level == o.level
        && d.expiry == o.expiry
        && d.uses == Some(o.uses)
        && d.receiver.as_ref() == Some(&o.receiver)
        && o.device == ctx.inner.device
        && !ctx.tx.exists(RECEIVING, d.link.as_bytes())?
    {
        ctx.tx
            .put(RECEIVING, d.link.as_bytes(), &semantic_declaration(d))?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Disclosure,
            "accepted a drop box matching the local offer and its named creator",
            level = d.level,
            creator = d.creator,
            expiry = d.expiry,
            space = d.space
        );
    }
    Ok(())
}

pub(super) fn offer_ended(ctx: &Ctx<'_>, link: LinkId) -> Result<bool> {
    let Some(offer) = ctx.tx.get::<DropOffer>(OFFER, link.as_bytes())? else {
        return Ok(false);
    };
    Ok(offer.expiry <= ctx.now
        || ctx
            .tx
            .get::<super::Declared>(super::DECLARED, link.as_bytes())?
            .is_some_and(|d| d.ended_at.is_some()))
}

/// The private receiver key of a plain drop box (an `age` identity), kept sealed locally.
const RECEIVER_KEY: &str = "link-receiver-key";
/// A deposit this endpoint is taking.
const TAKING: &str = "link-deposit-taking";
/// What a deposit being taken will say in the space, kept sealed locally.
const CONTENT: &str = "link-deposit-content";
/// The verified descriptor of a drop box this endpoint opened, and the bearer factor in it.
// Earlier cached descriptors lack the verified link level needed to enforce withdrawal.
// Reopen the link before posting instead of inferring a level from the receiver.
pub(super) const DESCRIPTOR: &str = "link-drop-descriptor-v2";
const FACTOR: &str = "link-drop-factor";
/// How long one pass waits for the messages it sent to be sequenced, so that a poster still
/// there is told soon. A later pass reports what took longer.
const LANDING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// How long a redeemed deposit whose message the outbox gave up on waits before it is sent again:
/// a minute at first, twice as long after each failure, and a day at most.
const RESEND: DurationMs = DurationMs::from_mins(1);
const MAX_RESEND: DurationMs = DurationMs::from_days(1);
/// Plain deposits, and secret ones, that one endpoint takes at once.
const MAX_TAKING: usize = 256;
/// The most ciphertext one deposit carries.
pub const MAX_CIPHERTEXT: usize = 700 * 1024;

/// How far this endpoint is with a deposit it takes.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Stage {
    /// The custodian is being asked to import a secret deposit. It may hold the value.
    Importing,
    /// Screened (and, if secret, held by the custodian): the broker is asked to redeem the link.
    Accepting,
    /// Redeemed, so it has to reach the space, which takes no message of this endpoint now, or
    /// whose outbox gave the last one up. It is tried again from `retry` on.
    Redeemed { retry: Timestamp },
    /// Redeemed, and the message is in the outbox.
    Sending(crate::OutboxId),
    /// Nothing was or will be redeemed for this secret deposit; what the custodian may hold of
    /// it has to go.
    Abandoned,
    /// The custodian holds a secret deposit, and the broker is asked to redeem the link. `open`
    /// counts the requests whose answer is not known: without one, nothing was redeemed.
    Asking { open: u32 },
}

#[derive(Clone, Serialize, Deserialize)]
struct Taking {
    space: SpaceId,
    link: LinkId,
    level: LinkLevel,
    secret: bool,
    digest: [u8; 32],
    acceptance: Signed<DepositAcceptance>,
    /// How often the outbox gave its message up.
    failures: u32,
    stage: Stage,
}

impl Taking {
    /// While an answer to its acceptance is missing, only the broker's verdict settles
    /// whether the receiver owes a notice. The poster need never return.
    fn may_be_redeemed(&self) -> bool {
        self.secret
            && matches!(
                self.stage,
                Stage::Accepting
                    | Stage::Asking { open: 1.. }
                    | Stage::Redeemed { .. }
                    | Stage::Sending(_)
            )
    }
}

/// A secret deposit for the custodian to import.
pub struct SecretDeposit {
    pub task: DepositTask,
    /// The depositor's device, authenticated by this endpoint's own trust anchors.
    pub certificate: DeviceCertificate,
}

/// A secret deposit by what names it: its task, its link and its digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositRef {
    pub id: [u8; 32],
    pub link: LinkId,
    pub digest: [u8; 32],
}

/// A plain drop box's fresh receiver, kept for opening deposits later.
pub(super) fn new_receiver(ctx: &mut Ctx<'_>, link: LinkId) -> Result<DropReceiver> {
    let identity = deposits::ReceiverIdentity::generate();
    private_put(ctx, RECEIVER_KEY, link, &identity.export())?;
    Ok(DropReceiver {
        principal: ctx.principal()?,
        age_recipient: identity.recipient(),
        secret: false,
    })
}

fn capability(level: LinkLevel) -> Result<CapabilityId> {
    rtk_links::endpoint::capability(level)
        .parse()
        .map_err(|_| SdkError::Outcome(Outcome::CapabilityAbsent))
}

/// The task is for a box this endpoint created and may still serve.
fn creator_task(ctx: &Ctx<'_>, task: &DepositTask, secret: bool) -> Result<()> {
    let d = &task.declaration;
    let me = ctx.principal()?;
    let expected = if d.creator == me {
        saved(ctx, d.link)?.draft
    } else {
        if offer_ended(ctx, d.link)? {
            return Err(Outcome::PolicyDenied.into());
        }
        ctx.tx
            .get::<Declaration>(RECEIVING, d.link.as_bytes())?
            .ok_or(Outcome::PolicyDenied)?
    };
    if d.expiry <= ctx.now
        || semantic_declaration(d) != expected
        || d.verb != LinkVerb::Post
        || d.receiver
            .as_ref()
            .is_none_or(|r| r.principal != me || r.secret != secret)
        || task.deposit.link != d.link
        || serving_cause(ctx, d)?.is_some()
    {
        return Err(Outcome::PolicyDenied.into());
    }
    task.deposit.check(d).map_err(mapped)
}

/// The creator's consent to receive from a stranger through its own box. Creating the box
/// invited the contact, so the defaults that guard against unsolicited strangers (an agent's
/// `deny`, a human's `ask`) do not apply: only a rule of the creator's own manifest that
/// refuses strangers in this space, or the authenticated `depositor` of a secret, its org or a
/// role it holds, ends it (§12.9: consent only subtracts).
fn consents(ctx: &Ctx<'_>, space: SpaceId, depositor: Option<PrincipalId>) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    let world = rtk_policy::ConsentWorld {
        unknown_sender: true,
        ..match depositor {
            Some(depositor) => {
                crate::consent::world(ctx, &record, depositor, Some(record.main_thread))?
            }
            None => rtk_policy::ConsentWorld {
                space: Some(space),
                thread: Some(record.main_thread),
                ..Default::default()
            },
        }
    };
    let manifest = crate::consent::for_decision(ctx)?.manifest;
    let refused = |action| {
        manifest
            .as_ref()
            .is_some_and(|manifest| rtk_policy::withdraws(ctx.now, manifest, action, &world))
    };
    if refused(rtk_proto::ConsentAction::Contact)
        || (depositor.is_some() && refused(rtk_proto::ConsentAction::Secrets))
    {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    if !record.policy.holds_at(ctx.principal()?, "send", ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Whether the creator takes this deposit at all: `Ok(Err(_))` when its authority or its rules
/// refuse, for good.
fn admits(
    ctx: &Ctx<'_>,
    task: &DepositTask,
    secret: bool,
) -> Result<std::result::Result<(), Outcome>> {
    // A secret names its depositor, whose signature is checked next; a plain deposit has none.
    let depositor = task.deposit.depositor.filter(|_| secret);
    match creator_task(ctx, task, secret)
        .and_then(|()| consents(ctx, task.declaration.space, depositor))
    {
        Ok(()) => Ok(Ok(())),
        Err(error) => match error.outcome() {
            outcome @ (Outcome::DeclinedByRecipientPolicy | Outcome::PolicyDenied) => {
                Ok(Err(outcome))
            }
            // What this endpoint cannot know now decides nothing.
            _ => Err(error),
        },
    }
}

/// The depositor's certificate, by which its authorization of exactly this sealed ciphertext
/// verifies. A depositor this endpoint never met introduces itself with the deposit. Its card
/// counts only as far as this endpoint's own trust anchors bear it out; without one that does, the
/// endpoint judges by what it knew before.
fn depositor(ctx: &Ctx<'_>, task: &DepositTask) -> Result<DeviceCertificate> {
    let authorization = task.authorization.as_ref().ok_or(Outcome::PolicyDenied)?;
    let DepositorAuthorization {
        depositor, device, ..
    } = authorization.statement;
    if let Some(card) = &task.introduction
        && let Ok(card) = rtk_codec::from_slice::<IdentityCard>(card)
        && card.principal() == depositor
    {
        card.take(ctx)?;
    }
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, depositor, device)?;
    let certificate = crate::facts::load(ctx.tx, depositor)?
        .and_then(|facts| Some(facts.entry(device)?.certificate.statement.clone()))
        .map(|certificate| DeviceCertificate {
            device_key: key,
            ..certificate
        })
        .ok_or(Outcome::NotAdmitted)?;
    let a = authorization.verify(&certificate.device_key)?;
    if Some(a.depositor) != task.deposit.depositor
        || a.link != task.deposit.link
        || a.digest != task.deposit.digest().map_err(mapped)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(certificate)
}

/// What a deposit says in the space.
fn payload(link: LinkId, digest: &[u8; 32], content: Vec<u8>, at: Timestamp) -> Payload {
    Payload::External(rtk_proto::ExternalPayload {
        source: poster(link),
        event_id: data_encoding::HEXLOWER.encode(digest),
        content,
        received_at: at,
    })
}

/// A deposit's message as this endpoint sends it.
fn compose(ctx: &Ctx<'_>, space: SpaceId, id: [u8; 32], payload: Payload) -> Result<Compose> {
    let record = crate::space::load(ctx.tx, space)?;
    let mut compose = Compose::new(space, record.main_thread, payload);
    compose.wake = WakeLevel::None;
    compose.request = Some(crate::outbox::RequestHeader {
        request_id: deposits::request_of(id),
        parent: None,
        op_class: OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    Ok(compose)
}

/// Whether the space takes a deposit's message from this endpoint now: the outbox's own gates
/// (a growth of members or destinations that waits for its human, a paused space, the right to
/// send), asked without queuing anything. A box takes nothing while it could not deliver it.
fn deliverable(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<bool> {
    ctx.tx.raw().execute_batch("SAVEPOINT deposit_probe")?;
    let probe = payload(LinkId::from_bytes([0; 16]), &[0; 32], vec![0], ctx.now);
    let queued =
        compose(ctx, space, [0; 32], probe).and_then(|probe| crate::outbox::queue(ctx, probe));
    ctx.tx
        .raw()
        .execute_batch("ROLLBACK TO deposit_probe; RELEASE deposit_probe")?;
    Ok(crate::receive::verdict(queued)?.is_ok())
}

/// Begin taking `task`, unless it is being taken already.
fn begin(ctx: &mut Ctx<'_>, task: &DepositTask, stage: Stage) -> Result<()> {
    if ctx.tx.exists(TAKING, &task.id)? {
        return Ok(());
    }
    let secret = task.deposit.secret;
    let taking = ctx.tx.scan::<Taking>(TAKING, &[])?;
    if taking.iter().filter(|(_, t)| t.secret == secret).count() >= MAX_TAKING {
        return Err(Outcome::Overloaded.into());
    }
    let certificate = ctx.identity()?.certificate.statement.clone();
    let acceptance = Signed::sign(
        DepositAcceptance::of(&task.deposit, &certificate).map_err(mapped)?,
        ctx.inner.keys().signing(),
    )?;
    let d = &task.declaration;
    ctx.tx.put(
        TAKING,
        &task.id,
        &Taking {
            space: d.space,
            link: d.link,
            level: d.level,
            secret,
            digest: task.deposit.digest().map_err(mapped)?,
            acceptance,
            failures: 0,
            stage,
        },
    )
}

/// Keep what the deposit will say in the space until it is there.
fn keep_content(ctx: &mut Ctx<'_>, task: &DepositTask, content: Vec<u8>) -> Result<()> {
    let digest = task.deposit.digest().map_err(mapped)?;
    let payload = payload(task.deposit.link, &digest, content, ctx.now);
    let bytes = Zeroizing::new(rtk_codec::to_vec(&payload)?);
    let sealed = seal_local(
        ctx.inner.keystore.as_ref(),
        ctx.rng,
        WRAP_INFO,
        &task.id,
        &bytes,
    )?;
    ctx.tx.put(CONTENT, &task.id, &sealed)
}

fn forget(ctx: &Ctx<'_>, id: &[u8]) -> Result<()> {
    ctx.tx.delete(CONTENT, id)?;
    ctx.tx.delete(TAKING, id)
}

fn put(ctx: &Ctx<'_>, id: [u8; 32], taking: &Taking, stage: Stage) -> Result<()> {
    let taking = Taking {
        stage,
        ..taking.clone()
    };
    ctx.tx.put(TAKING, &id, &taking)
}

/// Whether a deposit has no space to reach. Removal can be temporary, so a secret
/// whose link may be redeemed waits for readmission. Closure is terminal. In a contradicted space a
/// deposit waits there, but no longer than its link lives.
fn stranded(ctx: &Ctx<'_>, taking: &Taking) -> Result<bool> {
    let space: Option<crate::space::SpaceRecord> = ctx
        .tx
        .get(crate::store::kind::SPACE, taking.space.as_bytes())?;
    let Some(space) = space else {
        return Ok(true);
    };
    if (space.state == crate::space::SpaceState::Removed && !taking.may_be_redeemed())
        || crate::space_close::load(ctx.tx, taking.space)?.is_some()
    {
        return Ok(true);
    }
    Ok(space.state == crate::space::SpaceState::Contradicted && link_over(ctx, taking.link)?)
}

/// Whether the link serves no more, as far as this endpoint knows.
fn link_over(ctx: &Ctx<'_>, link: LinkId) -> Result<bool> {
    let saved = ctx.tx.get::<Saved>(RECORD, link.as_bytes())?;
    match saved {
        Some(saved) => Ok(saved.over(ctx.now)),
        None if ctx.tx.exists(OFFER, link.as_bytes())? => offer_ended(ctx, link),
        None => Ok(true),
    }
}

/// How long to wait before a message that the outbox gave up on for `outcome` is sent again, after
/// `failures` earlier ones. Nothing if it must not be: it was for the members of a time before this
/// endpoint was removed, or it was burned.
fn resend_after(outcome: &Outcome, failures: u32) -> Option<DurationMs> {
    if matches!(
        outcome,
        Outcome::NotAdmitted | Outcome::TargetBurned | Outcome::BurnedBeforeDelivery
    ) {
        return None;
    }
    let wait = RESEND.as_millis().saturating_mul(1 << failures.min(20));
    Some(DurationMs::from_millis(wait.min(MAX_RESEND.as_millis())))
}

/// Give a deposit up: there is no space of this endpoint for it to reach. What the custodian holds
/// of a secret goes with it, because its creator is told of it nowhere.
fn give_up(ctx: &Ctx<'_>, id: [u8; 32], taking: &Taking) -> Result<()> {
    if taking.secret {
        ctx.tx.delete(CONTENT, &id)?;
        put(ctx, id, taking, Stage::Abandoned)
    } else {
        forget(ctx, &id)
    }
}

/// On readmission, never resend old plain content. A secret is in custody,
/// not in its notice. Keep the obligation to settle it with the broker and
/// announce a pending activation through the current space's send gates.
pub(crate) fn abandon(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    for (key, taking) in ctx.tx.scan::<Taking>(TAKING, &[])? {
        if taking.space != space || taking.stage == Stage::Abandoned || taking.may_be_redeemed() {
            continue;
        }
        if let Stage::Sending(outbox) = taking.stage
            && let Some(entry) = crate::outbox::load(ctx.tx, outbox)?
            && matches!(entry.state, crate::outbox::EntryState::Accepted { .. })
        {
            continue;
        }
        let id = key
            .as_slice()
            .try_into()
            .map_err(|_| crate::store::corrupt("deposit"))?;
        give_up(ctx, id, &taking)?;
    }
    Ok(())
}

/// The link was redeemed: send the deposit's message like any other of this endpoint. While the
/// space takes none, the content stays, however long ago the link ended.
fn send(ctx: &mut Ctx<'_>, id: [u8; 32], taking: &Taking) -> Result<Option<crate::OutboxId>> {
    if stranded(ctx, taking)? {
        return give_up(ctx, id, taking).map(|()| None);
    }
    if !deliverable(ctx, taking.space)? {
        if !matches!(taking.stage, Stage::Redeemed { .. }) {
            put(ctx, id, taking, Stage::Redeemed { retry: ctx.now })?;
        }
        return Ok(None);
    }
    if taking.secret {
        // The receiver may have a new consent manifest since screening, in
        // particular on readmission. Never send on the old authority alone.
        consents(ctx, taking.space, taking.acceptance.statement.importer)?;
    }
    let sealed: SealedLocal = ctx
        .tx
        .get(CONTENT, &id)?
        .ok_or_else(|| crate::store::missing("deposit content"))?;
    let bytes = open_local(ctx.inner.keystore.as_ref(), &sealed, WRAP_INFO, &id)?;
    let message = compose(ctx, taking.space, id, rtk_codec::from_slice(&bytes)?)?;
    let outbox = crate::outbox::queue(ctx, message)?;
    put(ctx, id, taking, Stage::Sending(outbox))?;
    Ok(Some(outbox))
}

/// A repeated acceptance returns the *original* link receipt. Redemption
/// can precede sequencing across a transfer. Unlike the annotation, this
/// receipt has no position. Require the named issuer, its time and link.
fn check_redemption(
    ctx: &Ctx<'_>,
    space: SpaceId,
    link: LinkId,
    signed: &deposits::SignedReceipt,
) -> Result<()> {
    use rtk_proto::{BrokerId, Issuer, ReceiptKind, ReceiptSubject};
    let issuer = signed.statement.issuer();
    let mut key = crate::sequencer::key(ctx, space)?;
    if issuer != Issuer::Broker(BrokerId::from_key(&key)) {
        let history = crate::succession::moves(ctx.tx, space)?;
        key = history
            .iter()
            .find(|term| {
                issuer == Issuer::Broker(BrokerId::from_key(&term.previous))
                    && signed.statement.observed_at() <= term.installed.statement.1
            })
            .ok_or(Outcome::TargetMismatch)?
            .previous;
    }
    let receipt = signed.verify(&key)?;
    if receipt.kind() != ReceiptKind::LinkRedeemed
        || !matches!(receipt.subject(), ReceiptSubject::Link { link: found, .. } if *found == link)
    {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(())
}

impl BrokerClient {
    /// One pass over the deposits waiting on this endpoint's plain drop boxes, and over those of
    /// either kind that it is taking. A fault in one deposit never stops the pass.
    pub async fn drive_deposits(&self) -> Result<()> {
        for (d, head) in self.waiting(false).await? {
            let space = d.space;
            if let Err(error) = self.screen(d, head).await {
                note!(
                    Warn,
                    Step::Message,
                    "drop box deposit not screened; tried again next pass",
                    space,
                    outcome = error.outcome()
                );
            }
        }
        self.advance_deposits().await
    }

    /// What waits on this endpoint's boxes of one kind and is not being taken yet. Each space with
    /// such a box is asked once; one that cannot be asked keeps none of the others. A box is asked
    /// after for a day beyond its expiry, because the broker deletes what lapsed when it is asked.
    /// What waits in a space that takes no message of this endpoint now goes on waiting.
    async fn waiting(&self, secret: bool) -> Result<Vec<(Declaration, DepositHead)>> {
        let only = self.successor_space;
        let boxes: BTreeMap<LinkId, Declaration> = self
            .endpoint
            .run(move |ctx| {
                let (route, _) = crate::succession::Route::load(ctx, only)?;
                let me = ctx.principal()?;
                Ok(ctx
                    .tx
                    .scan::<Saved>(RECORD, &[])?
                    .into_iter()
                    .filter(|(_, saved)| saved.committed && saved.ended.is_none())
                    .map(|(_, saved)| saved.draft)
                    .chain(
                        ctx.tx
                            .scan::<Declaration>(RECEIVING, &[])?
                            .into_iter()
                            .map(|(_, d)| d),
                    )
                    .filter(|d| {
                        route.serves(d.space)
                            && d.verb == LinkVerb::Post
                            && d.receiver
                                .as_ref()
                                .is_some_and(|r| r.principal == me && r.secret == secret)
                            && d.expiry.saturating_add(DurationMs::from_days(1)) > ctx.now
                    })
                    .map(|d| (d.link, d))
                    .collect())
            })
            .await?;
        let spaces: BTreeSet<_> = boxes.values().map(|d| d.space).collect();
        let mut waiting = Vec::new();
        for space in spaces {
            match self.poll_deposits(space).await {
                Ok(heads) => waiting.extend(
                    heads
                        .into_iter()
                        .filter_map(|head| Some((boxes.get(&head.link)?.clone(), head))),
                ),
                Err(error) => {
                    note!(
                        Warn,
                        Step::Message,
                        "drop boxes of a space not asked after; tried again next pass",
                        space,
                        outcome = error.outcome()
                    );
                }
            }
        }
        self.endpoint
            .run(move |ctx| {
                let mut fresh = Vec::new();
                let mut deliver = BTreeMap::new();
                for (d, head) in waiting {
                    let taking = ctx.tx.get::<Taking>(TAKING, &head.id)?;
                    if taking.is_some_and(|taking| taking.stage != Stage::Importing) {
                        continue;
                    }
                    let open = match deliver.get(&d.space) {
                        Some(open) => *open,
                        None => {
                            let open = deliverable(ctx, d.space)?;
                            deliver.insert(d.space, open);
                            open
                        }
                    };
                    if open {
                        fresh.push((d, head));
                    }
                }
                Ok(fresh)
            })
            .await
    }

    async fn poll_deposits(&self, space: SpaceId) -> Result<Vec<DepositHead>> {
        let frame = self
            .domain_request(
                // Every level's handler serves the same ops; L1 carries them.
                capability(LinkLevel::L1)?,
                deposits::POLL.into(),
                DepositPoll { space },
            )
            .await?;
        let heads: Vec<DepositHead> = rtk_codec::from_slice(&frame.body)?;
        if heads.len() > deposits::MAX_TASKS {
            return Err(Outcome::Malformed.into());
        }
        Ok(heads)
    }

    async fn fetch_deposit(
        &self,
        (space, link, level): (SpaceId, LinkId, LinkLevel),
        id: [u8; 32],
    ) -> Result<DepositTask> {
        let frame = self
            .domain_request(
                capability(level)?,
                deposits::FETCH.into(),
                DepositFetch {
                    space,
                    link,
                    task: id,
                },
            )
            .await?;
        let task: DepositTask = rtk_codec::from_slice(&frame.body)?;
        if task.id != id || task.declaration.space != space || task.declaration.link != link {
            return Err(Outcome::Malformed.into());
        }
        Ok(task)
    }

    /// Refuse one waiting deposit for good: a plain one this endpoint cannot accept, or a secret
    /// one its custodian would not import. Nothing is redeemed, and a waiting poster is told.
    pub async fn reject_deposit(&self, task: &DepositTask, outcome: Outcome) -> Result<()> {
        let id = task.id;
        self.domain_request(
            capability(task.declaration.level)?,
            deposits::REJECT.into(),
            DepositReject {
                space: task.declaration.space,
                link: task.declaration.link,
                task: id,
                outcome,
            },
        )
        .await?;
        self.endpoint
            .run(move |ctx| match ctx.tx.get::<Taking>(TAKING, &id)? {
                // The custodian was asked to import it, and may hold it.
                Some(taking) if taking.secret => put(ctx, id, &taking, Stage::Abandoned),
                _ => forget(ctx, &id),
            })
            .await
    }

    /// Screen one plain deposit: open it, check the creator's authority and consent, and keep
    /// what it says until the link is redeemed. A deposit the creator's rules refuse, or that
    /// does not open, is rejected; a fault here or in what this endpoint knows leaves it waiting.
    async fn screen(&self, d: Declaration, head: DepositHead) -> Result<()> {
        let task = self
            .fetch_deposit((d.space, d.link, d.level), head.id)
            .await?;
        let screened = task.clone();
        let verdict = self
            .endpoint
            .run(move |ctx| {
                if let Err(outcome) = admits(ctx, &screened, false)? {
                    return Ok(Err(outcome));
                }
                let d = &screened.declaration;
                let key = private_get(ctx, RECEIVER_KEY, d.link)?.ok_or(Outcome::PolicyDenied)?;
                let receiver = deposits::ReceiverIdentity::parse(&key).map_err(mapped)?;
                let content = match receiver.open(d, &screened.deposit) {
                    Ok(content) => content,
                    Err(error) => return Ok(Err(error.outcome())),
                };
                begin(ctx, &screened, Stage::Accepting)?;
                keep_content(ctx, &screened, content.to_vec())?;
                Ok(Ok(()))
            })
            .await?;
        match verdict {
            Ok(()) => Ok(()),
            Err(outcome) => self.reject_deposit(&task, outcome).await,
        }
    }

    /// Take every screened deposit as far as it goes: have the broker redeem the link for it,
    /// send its message, and report where that was sequenced.
    pub async fn advance_deposits(&self) -> Result<()> {
        let mut sent = Vec::new();
        for (id, taking) in self.taking().await? {
            let result = match taking.stage {
                Stage::Importing | Stage::Abandoned => continue,
                Stage::Accepting | Stage::Asking { .. } => self.redeem(id, &taking).await,
                Stage::Redeemed { retry } => self.send_redeemed(id, &taking, retry).await,
                Stage::Sending(outbox) => self
                    .report_landing(id, &taking, outbox)
                    .await
                    .map(|()| None),
            };
            match result {
                Ok(outbox) => sent.extend(outbox.map(|outbox| (id, taking, outbox))),
                Err(error) => {
                    note!(
                        Warn,
                        Step::Message,
                        "drop box deposit not brought further; tried again next pass",
                        space = taking.space,
                        outcome = error.outcome()
                    );
                }
            }
        }
        if !sent.is_empty() {
            self.endpoint.notify();
            self.flush();
        }
        let deadline = tokio::time::Instant::now() + LANDING_WAIT;
        for (id, taking, outbox) in sent {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if let Err(error) = self.wait_accepted(outbox, left).await {
                note!(
                    Wait,
                    Step::Message,
                    "waited for the broker to take a deposit's message",
                    limit = LANDING_WAIT,
                    elapsed = LANDING_WAIT.saturating_sub(
                        deadline.saturating_duration_since(tokio::time::Instant::now())
                    ),
                    space = taking.space,
                    outcome = error.outcome()
                );
            }
            if let Err(error) = self.report_landing(id, &taking, outbox).await {
                note!(
                    Warn,
                    Step::Message,
                    "where a deposit was sequenced is not reported yet; tried again next pass",
                    space = taking.space,
                    limit = LANDING_WAIT,
                    outcome = error.outcome()
                );
            }
        }
        Ok(())
    }

    async fn taking(&self) -> Result<Vec<([u8; 32], Taking)>> {
        let only = self.successor_space;
        self.endpoint
            .run(move |ctx| {
                let (route, _) = crate::succession::Route::load(ctx, only)?;
                ctx.tx
                    .scan::<Taking>(TAKING, &[])?
                    .into_iter()
                    .filter(|(_, taking)| route.serves(taking.space))
                    .map(|(key, taking)| {
                        let id = key
                            .as_slice()
                            .try_into()
                            .map_err(|_| crate::store::corrupt("deposit"))?;
                        Ok((id, taking))
                    })
                    .collect()
            })
            .await
    }

    /// Ask for the redemption of one screened deposit, and send its message once the broker
    /// committed it. Nothing is asked for while the message could not be sent.
    async fn redeem(&self, id: [u8; 32], taking: &Taking) -> Result<Option<crate::OutboxId>> {
        let (space, link) = (taking.space, taking.link);
        // Without a session nothing would be sent, and no answer be missing.
        let in_session = self.status().borrow().in_session();
        let hold = self
            .endpoint
            .run(move |ctx| {
                let Some(current) = ctx.tx.get::<Taking>(TAKING, &id)? else {
                    return Ok(true);
                };
                if current.may_be_redeemed()
                    && crate::space::load(ctx.tx, space)?.state == crate::SpaceState::Removed
                {
                    return Ok(true);
                }
                if stranded(ctx, &current)? {
                    // The broker answers no question of somebody who is not a member.
                    return give_up(ctx, id, &current).map(|()| true);
                }
                let over = link_over(ctx, link)?;
                // The end of a link is asked about all the same: the broker says that nothing was
                // or will be redeemed.
                if !in_session || !over && !deliverable(ctx, space)? {
                    return Ok(true);
                }
                if let Stage::Asking { open } = current.stage {
                    let open = open.saturating_add(1);
                    put(ctx, id, &current, Stage::Asking { open })?;
                }
                Ok(false)
            })
            .await?;
        if hold {
            return Ok(None);
        }
        let answer = self
            .domain_request(
                capability(taking.level)?,
                deposits::ACCEPT.into(),
                DepositAccept {
                    space,
                    link,
                    task: id,
                    acceptance: taking.acceptance.clone(),
                },
            )
            .await;
        // Who is no member is told so before anything is redeemed.
        if let Err(error) = &answer
            && matches!(error.outcome(), Outcome::NotFound | Outcome::NotAdmitted)
        {
            self.endpoint
                .run(move |ctx| match ctx.tx.get::<Taking>(TAKING, &id)? {
                    Some(taking) if let Stage::Asking { open } = taking.stage => {
                        let open = open.saturating_sub(1);
                        put(ctx, id, &taking, Stage::Asking { open })
                    }
                    _ => Ok(()),
                })
                .await?;
        }
        let frame = answer?;
        rtk_env::failpoint!("dropbox.after_redemption")?;
        let result: DepositResult = rtk_codec::from_slice(&frame.body)?;
        rtk_env::failpoint!("endpoint.deposit.redeemed")?;
        self.endpoint
            .run(move |ctx| {
                // Another pass may have been told the same meanwhile, and gone on.
                let Some(taking) = ctx.tx.get::<Taking>(TAKING, &id)?.filter(|taking| {
                    matches!(taking.stage, Stage::Accepting | Stage::Asking { .. })
                }) else {
                    return Ok(None);
                };
                let DepositResult::Redeemed { receipt, .. } = result else {
                    return give_up(ctx, id, &taking).map(|()| None);
                };
                check_redemption(ctx, taking.space, taking.link, &receipt)?;
                send(ctx, id, &taking)
            })
            .await
    }

    /// Try again to send a message the link was redeemed for.
    async fn send_redeemed(
        &self,
        id: [u8; 32],
        taking: &Taking,
        retry: Timestamp,
    ) -> Result<Option<crate::OutboxId>> {
        let taking = taking.clone();
        self.endpoint
            .run(move |ctx| {
                let current = ctx.tx.get::<Taking>(TAKING, &id)?;
                if current.is_none_or(|now| now.stage != taking.stage) {
                    return Ok(None);
                }
                // That there is no space left is acted on at once, whatever the message still had
                // to wait for.
                if ctx.now < retry && !stranded(ctx, &taking)? {
                    return Ok(None);
                }
                send(ctx, id, &taking)
            })
            .await
    }

    /// Tell the broker where a deposit's message was sequenced, and be done with it. One whose
    /// message the outbox gave up on is sent again after a while: the link was redeemed for it.
    async fn report_landing(
        &self,
        id: [u8; 32],
        taking: &Taking,
        outbox: crate::OutboxId,
    ) -> Result<()> {
        let entry = self
            .endpoint
            .run(move |ctx| crate::outbox::load(ctx.tx, outbox))
            .await?;
        match entry.map(|entry| entry.state) {
            Some(crate::outbox::EntryState::Accepted {
                header, annotation, ..
            }) => {
                rtk_env::failpoint!("dropbox.before_landing")?;
                let reported = self
                    .domain_request(
                        capability(taking.level)?,
                        deposits::LANDED.into(),
                        DepositLanded {
                            space: taking.space,
                            link: taking.link,
                            task: id,
                            header,
                            annotation: *annotation,
                        },
                    )
                    .await;
                // The message is in the space; a redemption the broker will not record it
                // against is nothing to keep asking about.
                if let Err(error) = reported
                    && error.outcome() != Outcome::NotFound
                {
                    return Err(error);
                }
            }
            None => {}
            Some(crate::outbox::EntryState::Failed(outcome)) => {
                let taking = taking.clone();
                return self
                    .endpoint
                    .run(move |ctx| {
                        // Another pass may already have requeued or finished this notice.
                        if ctx
                            .tx
                            .get::<Taking>(TAKING, &id)?
                            .is_none_or(|current| current.stage != taking.stage)
                        {
                            return Ok(());
                        }
                        crate::outbox::forget_body(ctx.tx, outbox.key())?;
                        if taking.secret && outcome == Outcome::NotAdmitted {
                            return put(ctx, id, &taking, Stage::Redeemed { retry: ctx.now });
                        }
                        let Some(wait) = resend_after(&outcome, taking.failures) else {
                            return give_up(ctx, id, &taking);
                        };
                        let retry = ctx.now.saturating_add(wait);
                        let failures = taking.failures.saturating_add(1);
                        let held = Taking { failures, ..taking };
                        put(ctx, id, &held, Stage::Redeemed { retry })
                    })
                    .await;
            }
            Some(
                crate::outbox::EntryState::Queued | crate::outbox::EntryState::Prepared { .. },
            ) => {
                // It waits in the outbox of a space it can no longer reach.
                let taking = taking.clone();
                return self
                    .endpoint
                    .run(move |ctx| {
                        if stranded(ctx, &taking)? {
                            // Whether or not a lost attempt of it was sequenced after all: this
                            // endpoint cannot learn that here any more.
                            crate::outbox::withdraw(ctx, outbox, Outcome::NotAdmitted)?;
                            give_up(ctx, id, &taking)?;
                        }
                        Ok(())
                    })
                    .await;
            }
        }
        self.endpoint.run(move |ctx| forget(ctx, &id)).await
    }
}

// The hand-off for secret deposits (PRD §13.5, §7.11). The endpoint never holds the value: it
// is sealed to the receiver's custodian key and imported by the custodian. An import is usable
// only after its creator's activation, so a deposit becomes the receiver's when the custodian
// holds it: the link is redeemed for it whether or not its poster is still there, the room then
// gets a notice naming the pending activation, and the sealed secret itself follows from the
// activation. The steps, in order, are what a custodian drives:
//
//   1. `secret_deposits()`              the deposits to import, each already checked against the
//                                       creator's rules, with its depositor authenticated;
//   2. `take_secret_deposit(task, ..)`  once the custodian holds the import; or `reject_deposit`;
//   3. `abandoned_deposits()`           those whose link ended before it was redeemed for them:
//                                       what the custodian holds of them goes, and then
//                                       `forget_deposit`.
impl BrokerClient {
    /// The secret deposits waiting on this endpoint's live secret boxes that its custodian has
    /// yet to import. One the creator's rules refuse, or whose depositor this endpoint cannot
    /// authenticate, is refused here for good: no custodian sees it, and no place of the box
    /// stays taken by it. No more of a box are begun than it has uses left, because an import
    /// counts against the custodian's allowance whether or not the link is redeemed for it.
    pub async fn secret_deposits(&self) -> Result<Vec<SecretDeposit>> {
        let mut found = Vec::new();
        let mut left: BTreeMap<LinkId, u32> = BTreeMap::new();
        for (d, head) in self.waiting(true).await? {
            let room = match left.get(&d.link) {
                Some(room) => *room,
                None => match self.uses_left(&d).await {
                    Ok(room) => room,
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Reception,
                            "secret drop box passed over: its uses are not known",
                            space = d.space,
                            outcome = error.outcome()
                        );
                        continue;
                    }
                },
            };
            let begun = self.begun(head.id).await?;
            if !begun && room == 0 {
                left.insert(d.link, 0);
                continue;
            }
            left.insert(d.link, if begun { room } else { room - 1 });
            match self.check_secret(&d, head.id).await {
                Ok(deposit) => found.extend(deposit),
                Err(error) => {
                    note!(
                        Warn,
                        Step::Reception,
                        "secret deposit not checked; tried again next pass",
                        space = d.space,
                        outcome = error.outcome()
                    );
                }
            }
        }
        Ok(found)
    }

    /// How many more deposits of `d` may be begun: its uses, without those the broker redeemed and
    /// those begun and not redeemed yet.
    async fn uses_left(&self, d: &Declaration) -> Result<u32> {
        // Counted before the broker is asked: a redemption in between is then counted twice, and
        // never missed.
        let begun = self
            .taking()
            .await?
            .iter()
            .filter(|(_, taking)| {
                taking.link == d.link
                    && matches!(
                        taking.stage,
                        Stage::Importing | Stage::Accepting | Stage::Asking { .. }
                    )
            })
            .count();
        let info = self.link_info(d.space, d.link).await?;
        let used = info
            .redemptions
            .saturating_add(u32::try_from(begun).unwrap_or(u32::MAX));
        Ok(d.uses.unwrap_or(u32::MAX).saturating_sub(used))
    }

    async fn begun(&self, id: [u8; 32]) -> Result<bool> {
        self.endpoint
            .run(move |ctx| ctx.tx.exists(TAKING, &id))
            .await
    }

    async fn check_secret(&self, d: &Declaration, id: [u8; 32]) -> Result<Option<SecretDeposit>> {
        let task = self.fetch_deposit((d.space, d.link, d.level), id).await?;
        let checked = task.clone();
        let verdict = self
            .endpoint
            .run(move |ctx| {
                if let Err(outcome) = admits(ctx, &checked, true)? {
                    return Ok(Err(outcome));
                }
                let certificate = match crate::receive::verdict(depositor(ctx, &checked))? {
                    Ok(certificate) => certificate,
                    Err(outcome) => return Ok(Err(outcome)),
                };
                // Noted before the custodian sees the value, so that a crash, or the link's end,
                // between the two leaves nothing behind.
                begin(ctx, &checked, Stage::Importing)?;
                Ok(Ok(certificate))
            })
            .await?;
        match verdict {
            Ok(certificate) => Ok(Some(SecretDeposit { task, certificate })),
            Err(outcome) => self.reject_deposit(&task, outcome).await.map(|()| None),
        }
    }

    /// The custodian holds `deposit`, pending activation: accept it. The room's notice names the
    /// depositor, the secret and the activation `proposal`, never the value.
    pub async fn take_secret_deposit(
        &self,
        deposit: SecretDeposit,
        name: String,
        proposal: rtk_types::ProposalId,
    ) -> Result<()> {
        let SecretDeposit { task, certificate } = deposit;
        self.endpoint
            .run(move |ctx| {
                let taking: Taking = ctx.tx.get(TAKING, &task.id)?.ok_or(Outcome::NotFound)?;
                if taking.stage != Stage::Importing {
                    return Ok(());
                }
                // No acceptance has left here yet. Removal before this point
                // still ends an unredeemed import.
                if stranded(ctx, &taking)? {
                    return give_up(ctx, task.id, &taking);
                }
                let text = format!(
                    "Sealed secret {name:?} deposited by {} is held by the receiver's custodian. \
                     It is not usable until its creator activates {proposal}",
                    certificate.principal
                );
                keep_content(ctx, &task, text.into_bytes())?;
                put(ctx, task.id, &taking, Stage::Asking { open: 0 })
            })
            .await?;
        self.advance_deposits().await
    }

    /// The secret deposits whose link ended, or was used up, before it was redeemed for them, and
    /// those that have no space of this endpoint to reach any more.
    pub async fn abandoned_deposits(&self) -> Result<Vec<DepositRef>> {
        let mut abandoned = Vec::new();
        for (id, taking) in self.taking().await? {
            let current = taking.clone();
            let stranded = self
                .endpoint
                .run(move |ctx| stranded(ctx, &current))
                .await?;
            let gone = match taking.stage {
                Stage::Abandoned => true,
                Stage::Importing if stranded => true,
                Stage::Importing => self
                    .fetch_deposit((taking.space, taking.link, taking.level), id)
                    .await
                    .is_err_and(|error| error.outcome() == Outcome::NotFound),
                Stage::Accepting
                | Stage::Asking { .. }
                | Stage::Redeemed { .. }
                | Stage::Sending(_) => false,
            };
            if gone {
                abandoned.push(DepositRef {
                    id,
                    link: taking.link,
                    digest: taking.digest,
                });
            }
        }
        Ok(abandoned)
    }

    /// The secret deposits that the custodian holds and the space was not told of yet, because the
    /// link was not redeemed for them or the space takes no message: their activation has to be
    /// possible when it is.
    pub async fn unannounced_deposits(&self) -> Result<Vec<DepositRef>> {
        Ok(self
            .taking()
            .await?
            .into_iter()
            .filter(|(_, taking)| {
                taking.may_be_redeemed() || matches!(taking.stage, Stage::Asking { .. })
            })
            .map(|(id, taking)| DepositRef {
                id,
                link: taking.link,
                digest: taking.digest,
            })
            .collect())
    }

    /// Nothing is left of an abandoned deposit.
    pub async fn forget_deposit(&self, deposit: DepositRef) -> Result<()> {
        self.endpoint.run(move |ctx| forget(ctx, &deposit.id)).await
    }
}

impl Endpoint {
    /// Post a deposit to a drop box this endpoint opened ([`BrokerClient::open_drop_box`]),
    /// authenticated by the box's bearer factor and, for a secret box, by this device's
    /// signature over the sealed ciphertext. `ciphertext` is the age file sealed to the box's
    /// receiver key (for a secret box, the receiver's custodian key). Posting the same ciphertext
    /// again is the same deposit. Returns where the broker sequenced it.
    pub async fn post_deposit(
        &self,
        link: LinkId,
        ciphertext: Vec<u8>,
        network: &rtk_net::Network,
    ) -> Result<rtk_proto::SignedAnnotation> {
        if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT {
            return Err(Outcome::Overloaded.into());
        }
        let (url, secret, factor, body) = self
            .run(move |ctx| {
                let info: DropBoxInfo = ctx
                    .tx
                    .get(DESCRIPTOR, link.as_bytes())?
                    .ok_or(Outcome::PolicyInputStale)?;
                super::require_level(ctx.tx, info.level)?;
                let secret = info.receiver.secret;
                let deposit = Deposit {
                    link,
                    receiver: info.receiver.principal,
                    depositor: secret.then_some(ctx.principal()).transpose()?,
                    secret,
                    ciphertext,
                };
                let body = if secret {
                    let authorization = deposit
                        .authorize(
                            &ctx.identity()?.certificate.statement,
                            ctx.inner.keys().signing(),
                        )
                        .map_err(mapped)?;
                    let card = IdentityCard::of(ctx, ctx.principal()?)?
                        .ok_or(Outcome::PolicyInputStale)?;
                    rtk_codec::to_vec(&deposits::SecretDepositSubmission {
                        home: crate::secret_gate::directory(ctx)?,
                        deposit,
                        authorization,
                        introduction: rtk_codec::to_vec(&card)?.into(),
                    })?
                } else {
                    deposit.ciphertext
                };
                let factor = private_get(ctx, FACTOR, link)?.ok_or(Outcome::PolicyDenied)?;
                let text =
                    std::str::from_utf8(&factor).map_err(|_| SdkError::from(Outcome::Malformed))?;
                let factor = rtk_links::dropbox::DepositCredential::parse(text).map_err(mapped)?;
                let url = rtk_links::urls::PublicLinkUrl::new(
                    rtk_net::Origin::parse(&info.origin)?,
                    link,
                )
                .map_err(mapped)?
                .as_str()
                .to_owned();
                Ok((url, secret, factor.expose_for_redemption(), body))
            })
            .await?;
        let mut request = rtk_net::HttpRequest::new(
            http::Method::POST,
            rtk_net::Destination::parse(&url)?,
            Zeroizing::new(body),
        );
        let mut header = http::HeaderValue::from_str(&format!("Bearer {}", factor.as_str()))
            .map_err(|_| SdkError::from(Outcome::Malformed))?;
        header.set_sensitive(true);
        request.headers.insert(http::header::AUTHORIZATION, header);
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static(if secret {
                "application/vnd.ratatoskr.secret-deposit"
            } else {
                "application/age"
            }),
        );
        let answer = network
            .send(
                request,
                rtk_net::Limits {
                    absolute: DurationMs::from_secs(65),
                    request_bytes: MAX_CIPHERTEXT + 8192,
                    response_bytes: 64 * 1024,
                    ..Default::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await?;
        // The uniform not-found says nothing was redeemed: the box is unknown, expired, revoked
        // or full, or the receiver did not take the deposit.
        if answer.status == http::StatusCode::NOT_FOUND {
            return Err(Outcome::NotFound.into());
        }
        // Too many deposits wait on the box, too many requests came from here, or the broker could
        // not look: this request did nothing, and the same ciphertext may be posted again.
        if matches!(
            answer.status,
            http::StatusCode::SERVICE_UNAVAILABLE | http::StatusCode::TOO_MANY_REQUESTS
        ) {
            return Err(Outcome::Overloaded.into());
        }
        if !answer.status.is_success()
            || answer
                .headers
                .get(http::header::CONTENT_TYPE)
                .is_some_and(|kind| kind.as_bytes() == deposits::PENDING_CONTENT.as_bytes())
        {
            return Err(Outcome::OutcomeUnknown { reason: None }.into());
        }
        // The broker says that it is there. An answer that does not prove it is no refusal.
        self.run(move |ctx| {
            let committed: deposits::DepositCommitted = rtk_codec::from_slice(&answer.body)?;
            let annotation = crate::sequencer::verify_item(ctx, &committed.annotation)?;
            check_redemption(ctx, annotation.space, link, &committed.receipt)?;
            if annotation.seq.0 == 0 {
                return Err(Outcome::TargetMismatch.into());
            }
            Ok(committed.annotation)
        })
        .await
        .map_err(|_| Outcome::OutcomeUnknown { reason: None }.into())
    }

    /// Remember a drop box's receiver and its bearer factor, privately, so that this endpoint
    /// can post to it. The caller has opened the box (fragment, passphrase) and verified its
    /// provenance.
    pub(super) async fn remember_drop_box(
        &self,
        info: DropBoxInfo,
        factor: &rtk_links::dropbox::DepositCredential,
    ) -> Result<()> {
        let factor = Zeroizing::new(factor.expose_for_redemption().as_bytes().to_vec());
        self.run_changed(move |ctx| {
            private_put(ctx, FACTOR, info.link, &factor)?;
            ctx.tx.put(DESCRIPTOR, info.link.as_bytes(), &info)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_sent_again_ever_more_rarely_and_never_against_a_final_verdict() {
        let after = |failures| resend_after(&Outcome::PolicyDenied, failures);
        assert_eq!(after(0), Some(DurationMs::from_mins(1)));
        assert_eq!(after(3), Some(DurationMs::from_mins(8)));
        assert_eq!(after(u32::MAX), Some(DurationMs::from_days(1)));
        for verdict in [
            Outcome::NotAdmitted,
            Outcome::TargetBurned,
            Outcome::BurnedBeforeDelivery,
        ] {
            assert_eq!(resend_after(&verdict, 0), None);
        }
    }
}
