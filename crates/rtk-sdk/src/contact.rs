//! Introductions to a principal this one shares no space with (PRD §12.9, §6.11; spec 10 §2.16):
//! the invitation to a direct space travels through the broker, sealed to the recipient's current
//! devices, lands in its airlock, and is answered only by its controller: there in a ceremony, or
//! beforehand by a contact rule it signed.
//!
//! Each device publishes an [`IntroductionCard`]: an encryption key its certified device key
//! signs, with the principal's authenticated facts. The sender encrypts only to the devices whose
//! certificates a fresh, witnessed KT lookup of the recipient holds. Every step carries its
//! author's card, so each side can authenticate and answer the other without having met it.
//!
//! The database owns the progress of both sides: [`Endpoint::drive_introductions`] takes each
//! exchange's next step and may be called again after any interruption.
use crate::endpoint::Ctx;
use crate::facts::{self, PrincipalFacts};
use crate::posture::MemberPosture;
use crate::receive::verdict;
use crate::space::{self, PendingAdmission};
use crate::{BrokerClient, Endpoint, Invitation, JoinDecision, JoinHandoff, Result, SdkError};
use rtk_broker::wire::{
    Accepted, IntroductionCardPublish, IntroductionCardRead, IntroductionCards,
    IntroductionContent, IntroductionList, IntroductionRead, IntroductionStep, IntroductionSubmit,
    IntroductionSummary, Introductions,
};
use rtk_crypto::{
    AeadKey, AeadNonce, HpkeEnvelope, KeyClass, StatementClass, X25519Public, X25519Secret,
};
use rtk_proto::{Signed, Statement};
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::BTreeMap;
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
/// given: the facts replay to a pinned org root, and the key verifies under the device they
/// certify.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct IntroductionCard {
    key: Signed<IntroductionKey>,
    facts: PrincipalFacts,
    posture: Option<Signed<MemberPosture>>,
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

/// Where an introduction this principal sent stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntroductionStatus {
    /// It waits: for the recipient, or for its controller. Nothing tells the two apart.
    Pending,
    /// The direct space is live.
    Accepted,
    /// It ended with this outcome.
    Ended(Outcome),
}
/// An introduction this principal sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentIntroduction {
    pub space: SpaceId,
    pub recipient: PrincipalId,
    pub until: Timestamp,
    pub status: IntroductionStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sent {
    recipient: PrincipalId,
    until: Timestamp,
    phase: Phase,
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
    },
    /// Hand over the Welcome.
    Welcome(ByteBuf),
    Done(IntroductionStatus),
}
/// Where an introduction this principal received stands here; the key is the inviting device's,
/// which alone can admit the answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Received {
    /// In the airlock, or decided there since.
    Held(X25519Public),
    /// This device's exact answer, on its way. It is kept before it is sent: an answer the broker
    /// holds is then never taken for another device's, however its reply was lost.
    Answering(X25519Public, ByteBuf),
    /// This device sent its join offer.
    Answered(X25519Public),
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
    let mut facts =
        facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    // A stranger needs the devices as KT holds them now, not every lookup that showed them.
    facts.kt = newest_lookup(&facts).cloned().into_iter().collect();
    Ok(IntroductionCard {
        key,
        facts,
        posture: crate::posture::held(ctx, ctx.inner.device)?,
    })
}

fn newest_lookup(facts: &PrincipalFacts) -> Option<&facts::KtProof> {
    facts
        .kt
        .iter()
        .filter(|proof| {
            matches!(
                proof.lookup.identifier,
                rtk_kt::LookupIdentifier::Principal(_)
            )
        })
        .max_by_key(|proof| proof.lookup.head.size)
}

/// Authenticate a card of `principal` and keep what it proves; returns the device's key.
fn accept_card(
    ctx: &mut Ctx<'_>,
    card: IntroductionCard,
    principal: PrincipalId,
) -> Result<(DeviceId, X25519Public)> {
    let key = &card.key.statement;
    if card.facts.credential.statement.principal_id != principal || key.principal != principal {
        return Err(Outcome::NotAdmitted.into());
    }
    let recorded = verdict(facts::record(ctx.tx, &ctx.inner.trust, ctx.now, card.facts))?;
    // An older card than what is already known of the principal proves nothing new.
    if let Err(outcome) = recorded
        && (outcome != Outcome::PolicyInputStale || facts::load(ctx.tx, principal)?.is_none())
    {
        return Err(outcome.into());
    }
    card.key.verify(&facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        principal,
        key.device,
    )?)?;
    // An absent or refused declaration never grants a stronger class (§4.8).
    if let Some(posture) = card.posture
        && posture.statement.principal == principal
        && let Err(outcome) = verdict(crate::posture::record(ctx, posture))?
    {
        tracing::debug!(%principal, %outcome, "introduced posture not recorded");
    }
    crate::receive::retry_waiting(ctx)?;
    Ok((key.device, key.key))
}

/// Whether KT holds `device` in `principal`'s device set at a fresh witnessed head.
fn current_device(ctx: &Ctx<'_>, principal: PrincipalId, device: DeviceId) -> Result<bool> {
    let Some(facts) = facts::load(ctx.tx, principal)? else {
        return Ok(false);
    };
    let trust = &ctx.inner.trust;
    Ok(verdict(facts.kt_evidence(
        ctx.tx,
        device,
        &trust.kt,
        trust,
        ctx.now,
        rtk_types::defaults::KT_MAX_STALENESS,
    ))?
    .is_ok())
}

fn aad(space: SpaceId, from: PrincipalId, to: PrincipalId) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(space, from, to))?)
}

fn seal(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    to: PrincipalId,
    devices: &BTreeMap<DeviceId, X25519Public>,
    handoff: JoinHandoff,
) -> Result<ByteBuf> {
    let step = Step {
        card: own_card(ctx)?,
        handoff,
    };
    let aad = aad(space, ctx.principal()?, to)?;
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
    space: SpaceId,
    from: PrincipalId,
    bytes: &[u8],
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
    let aad = aad(space, from, ctx.principal()?)?;
    let key = rtk_crypto::hpke_open(&secret, INFO, &aad, share)?;
    let key = AeadKey::from_bytes(Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
    ));
    let bytes = key.open(&AeadNonce(sealed.nonce), &aad, &sealed.body)?;
    let step: Step = rtk_codec::from_slice(&bytes)?;
    let (device, key) = accept_card(ctx, step.card, from)?;
    Ok((device, key, step.handoff))
}

fn put_sent(ctx: &Ctx<'_>, space: SpaceId, sent: &Sent) -> Result<()> {
    ctx.tx.put(SENT, space.as_bytes(), sent)
}
fn put_received(ctx: &Ctx<'_>, space: SpaceId, state: Received) -> Result<()> {
    ctx.tx.put(RECEIVED, space.as_bytes(), &state)
}
/// Whether the introduction to `space` that this principal received is over.
pub(crate) fn received_ended(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let state: Option<Received> = ctx.tx.get(RECEIVED, space.as_bytes())?;
    Ok(matches!(state, Some(Received::Done)))
}
fn answering(ctx: &Ctx<'_>, space: SpaceId, key: X25519Public, answer: &ByteBuf) -> Result<()> {
    put_received(ctx, space, Received::Answering(key, answer.clone()))
}
/// Seal this device's standing join offer for `space` to the inviting device, or `None` when its
/// controller accepted nothing.
fn seal_offer(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    to: PrincipalId,
    key: X25519Public,
) -> Result<Option<ByteBuf>> {
    let Some(offer) = space::standing_offer(ctx, space)? else {
        return Ok(None);
    };
    let device = offer.invitation.statement.inviter_device;
    let handoff = JoinHandoff::Offer(offer);
    seal(ctx, space, to, &[(device, key)].into(), handoff).map(Some)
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
            let pending = ctx
                .tx
                .scan::<Sent>(SENT, &[])?
                .into_iter()
                .filter(|(_, sent)| !matches!(sent.phase, Phase::Done(_)))
                .count();
            if pending >= 128 {
                return Err(Outcome::Overloaded.into());
            }
            let space = statement.space;
            let sent = Sent {
                recipient: statement.invitee,
                until: statement.expires,
                phase: Phase::Seal(Box::new(invitation)),
            };
            put_sent(ctx, space, &sent)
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
                    && waiting.contains(&invitation.statement.space)
                {
                    return Ok(Some((invitation.statement.space, proposal.id)));
                }
            }
            Ok(None)
        })
        .await
    }

    /// The introductions this principal sent, until their window lapses.
    pub async fn sent_introductions(&self) -> Result<Vec<SentIntroduction>> {
        self.run(|ctx| {
            let mut items = Vec::new();
            for (key, sent) in ctx.tx.scan::<Sent>(SENT, &[])? {
                if sent.until > ctx.now {
                    items.push(SentIntroduction {
                        space: SpaceId::from_bytes(crate::store::exact(&key, "introduction key")?),
                        recipient: sent.recipient,
                        until: sent.until,
                        status: match sent.phase {
                            Phase::Done(status) => status,
                            _ => IntroductionStatus::Pending,
                        },
                    });
                }
            }
            items.sort_by_key(|item| item.until);
            Ok(items)
        })
        .await
    }

    /// Take every introduction's next step once: publish this device's card, read what other
    /// principals sent this one, and advance what this one sent. `kt` refreshes a recipient's
    /// lookup when its own card holds no fresh one. One exchange's fault never stops the others;
    /// the first fault is returned after the pass.
    pub async fn drive_introductions(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
    ) -> Result<()> {
        self.publish_introduction_card(client).await?;
        let mut failure = None;
        let listed: Introductions = client.request(&IntroductionList {}, WAIT).await?;
        // What the broker lists no more has lapsed there.
        let kept: std::collections::BTreeSet<SpaceId> =
            listed.introductions.iter().map(|s| s.space).collect();
        self.run(move |ctx| {
            for (key, _) in ctx.tx.scan::<Received>(RECEIVED, &[])? {
                let space = SpaceId::from_bytes(crate::store::exact(&key, "introduction key")?);
                if !kept.contains(&space) {
                    ctx.tx.delete(RECEIVED, &key)?;
                }
            }
            Ok(())
        })
        .await?;
        for summary in listed.introductions {
            if let Err(error) = self.receive_introduction(client, summary).await {
                let outcome = error.outcome();
                if !waits(&error)
                    && let Err(error) = self
                        .drop_introduction(client, summary, outcome != Outcome::NotVisible)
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
                    if sent.until <= ctx.now {
                        ctx.tx.delete(SENT, &key)?;
                        ctx.tx.delete(crate::store::kind::DIRECT_PROPOSAL, &key)?;
                    } else if !matches!(sent.phase, Phase::Done(_)) {
                        let space =
                            SpaceId::from_bytes(crate::store::exact(&key, "introduction key")?);
                        open.push((space, sent));
                    }
                }
                Ok(open)
            })
            .await?;
        for (space, sent) in sent {
            let mut ended = sent.clone();
            if let Err(error) = self.advance_introduction(client, kt, space, sent).await {
                if !waits(&error) {
                    ended.phase = Phase::Done(IntroductionStatus::Ended(error.outcome()));
                    self.run_changed(move |ctx| put_sent(ctx, space, &ended))
                        .await?;
                }
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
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

    /// Be done with an introduction this device cannot take. Where no other device of this
    /// principal could either, it ends at the broker too, and gives up its place there.
    async fn drop_introduction(
        &self,
        client: &BrokerClient,
        summary: IntroductionSummary,
        end: bool,
    ) -> Result<()> {
        let space = summary.space;
        tracing::info!(%space, "introduction dropped");
        if end {
            let recipient = self.run(|ctx| ctx.principal()).await?;
            let step = IntroductionStep::End;
            let _: Accepted = client
                .request(
                    &IntroductionSubmit {
                        recipient,
                        space,
                        step,
                    },
                    WAIT,
                )
                .await?;
        }
        self.run_changed(move |ctx| put_received(ctx, space, Received::Done))
            .await
    }

    async fn receive_introduction(
        &self,
        client: &BrokerClient,
        summary: IntroductionSummary,
    ) -> Result<()> {
        let IntroductionSummary { space, sender, .. } = summary;
        let (me, state) = self
            .run(move |ctx| {
                Ok((
                    ctx.principal()?,
                    ctx.tx.get::<Received>(RECEIVED, space.as_bytes())?,
                ))
            })
            .await?;
        let settle = async |state| {
            self.run_changed(move |ctx| put_received(ctx, space, state))
                .await
        };
        let submit = async |step| {
            let _: Accepted = client
                .request(
                    &IntroductionSubmit {
                        recipient: me,
                        space,
                        step,
                    },
                    WAIT,
                )
                .await?;
            rtk_env::failpoint!("introduction.after_step")?;
            Ok::<_, SdkError>(())
        };
        let read = async || -> Result<IntroductionContent> {
            client
                .request(
                    &IntroductionRead {
                        recipient: me,
                        space,
                    },
                    WAIT,
                )
                .await
        };
        match state {
            Some(Received::Done) => Ok(()),
            // Another device of this principal answered, or the exchange is over: this device's
            // copy leaves the airlock.
            None | Some(Received::Held(_)) if summary.ended || summary.answered => {
                if state.is_some() {
                    self.decline_from_airlock(space).await?;
                }
                settle(Received::Done).await
            }
            None => {
                let Some(bytes) = read().await?.introduction else {
                    return settle(Received::Done).await;
                };
                let decided = self
                    .run_changed(move |ctx| {
                        let (device, key, handoff) = open(ctx, space, sender, &bytes)?;
                        // The two people of a direct space showed their cards in the step itself.
                        let JoinHandoff::Invitation(invitation, _) = handoff else {
                            return Err(Outcome::Malformed.into());
                        };
                        let statement = &invitation.statement;
                        if statement.space != space
                            || statement.inviter != sender
                            || statement.inviter_device != device
                            || !matches!(
                                statement.group.membership,
                                rtk_mls::MembershipLock::Pair(..)
                            )
                        {
                            return Err(Outcome::PolicyDenied.into());
                        }
                        let offer = match space::consider(ctx, invitation)? {
                            JoinDecision::Held { .. } => {
                                put_received(ctx, space, Received::Held(key))?;
                                return Ok(Some(None));
                            }
                            JoinDecision::Offer(offer) => JoinHandoff::Offer(*offer),
                            JoinDecision::Declined => return Ok(None),
                        };
                        let answer = seal(ctx, space, sender, &[(device, key)].into(), offer)?;
                        answering(ctx, space, key, &answer)?;
                        Ok(Some(Some((answer, key))))
                    })
                    .await?;
                match decided {
                    Some(Some((answer, key))) => {
                        submit(IntroductionStep::Answer(answer)).await?;
                        settle(Received::Answered(key)).await
                    }
                    Some(None) => Ok(()),
                    // Declined by the manifest: its sender learns that it ended, and no more.
                    None => {
                        submit(IntroductionStep::End).await?;
                        settle(Received::Done).await
                    }
                }
            }
            Some(Received::Answering(..)) if summary.ended => settle(Received::Done).await,
            Some(Received::Answering(key, answer)) => {
                submit(IntroductionStep::Answer(answer)).await?;
                settle(Received::Answered(key)).await
            }
            Some(Received::Held(key)) => {
                let answer = self
                    .run(move |ctx| {
                        if space::in_airlock(ctx, space)? {
                            return Ok(None);
                        }
                        let answer = seal_offer(ctx, space, sender, key)?;
                        if let Some(answer) = &answer {
                            answering(ctx, space, key, answer)?;
                        }
                        Ok(Some(answer))
                    })
                    .await?;
                match answer {
                    // Its controller has not decided.
                    None => Ok(()),
                    Some(Some(answer)) => {
                        submit(IntroductionStep::Answer(answer)).await?;
                        settle(Received::Answered(key)).await
                    }
                    // Declined, or lapsed: it burned here, and its sender learns nothing more.
                    Some(None) => {
                        submit(IntroductionStep::End).await?;
                        settle(Received::Done).await
                    }
                }
            }
            Some(Received::Answered(_)) if summary.ended => settle(Received::Done).await,
            Some(Received::Answered(_)) if summary.welcomed => {
                let Some(bytes) = read().await?.welcome else {
                    return settle(Received::Done).await;
                };
                self.run_changed(move |ctx| {
                    let (_, _, handoff) = open(ctx, space, sender, &bytes)?;
                    let JoinHandoff::Welcome(welcome) = handoff else {
                        return Err(Outcome::Malformed.into());
                    };
                    if welcome.invitation.statement.space != space {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    // A Welcome accepted before this step was recorded is not accepted again.
                    if space::find(ctx.tx, space)?.is_none() {
                        space::accept_welcome(ctx, welcome)?;
                    }
                    Ok(())
                })
                .await?;
                submit(IntroductionStep::End).await?;
                settle(Received::Done).await
            }
            // The sender was away while the join-consent lapsed: the consent the controller gave
            // still stands, so it is signed again over a fresh KeyPackage.
            Some(Received::Answered(key)) => {
                let answer = self
                    .run(move |ctx| {
                        if space::offer_stands(ctx, space)? {
                            return Ok(None);
                        }
                        let answer = seal_offer(ctx, space, sender, key)?;
                        if let Some(answer) = &answer {
                            answering(ctx, space, key, answer)?;
                        }
                        Ok(answer)
                    })
                    .await?;
                match answer {
                    Some(answer) => {
                        submit(IntroductionStep::Answer(answer)).await?;
                        settle(Received::Answered(key)).await
                    }
                    None => Ok(()),
                }
            }
        }
    }

    async fn advance_introduction(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        space: SpaceId,
        sent: Sent,
    ) -> Result<()> {
        let Sent {
            recipient,
            until,
            phase,
        } = sent;
        let at = move |phase| Sent {
            recipient,
            until,
            phase,
        };
        let submit = async |step| {
            let _: Accepted = client
                .request(
                    &IntroductionSubmit {
                        recipient,
                        space,
                        step,
                    },
                    WAIT,
                )
                .await?;
            rtk_env::failpoint!("introduction.after_step")?;
            Ok::<_, SdkError>(())
        };
        let next = match phase {
            Phase::Done(_) => return Ok(()),
            Phase::Seal(invitation) => {
                let cards: IntroductionCards = client
                    .request(
                        &IntroductionCardRead {
                            principal: recipient,
                        },
                        WAIT,
                    )
                    .await?;
                let keys = self
                    .run_changed(move |ctx| {
                        let mut keys = BTreeMap::new();
                        for (device, card) in cards.cards {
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
                        Ok(keys)
                    })
                    .await?;
                if let Some(kt) = kt
                    && !self.any_current(recipient, &keys).await?
                {
                    self.refresh_principal_kt(kt, recipient).await?;
                }
                self.run_changed(move |ctx| {
                    let mut current = BTreeMap::new();
                    for (device, key) in keys {
                        if current_device(ctx, recipient, device)? {
                            current.insert(device, key);
                        }
                    }
                    if current.is_empty() {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    let handoff = JoinHandoff::Invitation(*invitation, Vec::new());
                    let sealed = seal(ctx, space, recipient, &current, handoff)?;
                    put_sent(ctx, space, &at(Phase::Submit(sealed)))
                })
                .await?;
                return Ok(());
            }
            Phase::Submit(bytes) => {
                submit(IntroductionStep::Introduce(bytes)).await?;
                Phase::Answer
            }
            Phase::Answer => {
                let content: IntroductionContent = client
                    .request(&IntroductionRead { recipient, space }, WAIT)
                    .await?;
                if content.ended {
                    Phase::Done(IntroductionStatus::Ended(
                        Outcome::DeclinedByRecipientPolicy,
                    ))
                } else {
                    let Some(answer) = content.answer else {
                        return Ok(());
                    };
                    self.run_changed(move |ctx| {
                        let (device, key, handoff) = open(ctx, space, recipient, &answer)?;
                        match handoff {
                            JoinHandoff::Offer(offer)
                                if offer.invitation.statement.space == space
                                    && offer.certificate.statement.device == device =>
                            {
                                // The recipient signs a consent again before it lapses: the
                                // Welcome must still find it standing.
                                if offer.consent.statement.expiry
                                    <= ctx.now.saturating_add(CONSENT_LEFT)
                                {
                                    return Ok(());
                                }
                                let pending = space::admit(ctx, offer)?;
                                crate::space_management::bind_admission(ctx, pending)?;
                                let next = Phase::Commit {
                                    pending,
                                    device,
                                    key,
                                };
                                put_sent(ctx, space, &at(next))
                            }
                            _ => Err(Outcome::Malformed.into()),
                        }
                    })
                    .await?;
                    client.flush();
                    return Ok(());
                }
            }
            Phase::Commit {
                pending,
                device,
                key,
            } => {
                match self.outbox_status(pending.commit).await? {
                    crate::OutboxStatus::Failed(outcome) => return Err(outcome.into()),
                    crate::OutboxStatus::Queued | crate::OutboxStatus::Held(_) => {
                        // The space went live here with the offer: its sequencer learns of it now.
                        self.publish_space(client, space).await?;
                        client.flush();
                        self.commit_native_change(client, pending.commit).await?;
                    }
                    crate::OutboxStatus::Accepted { .. } => {}
                }
                let welcome = self.welcome(pending).await?;
                self.run_changed(move |ctx| {
                    let to = [(device, key)].into();
                    let sealed = seal(ctx, space, recipient, &to, JoinHandoff::Welcome(welcome))?;
                    put_sent(ctx, space, &at(Phase::Welcome(sealed)))
                })
                .await?;
                return Ok(());
            }
            Phase::Welcome(bytes) => match submit(IntroductionStep::Welcome(bytes)).await {
                // The recipient ended it without ever having had this Welcome.
                Err(error) if error.outcome() == Outcome::PolicyDenied => Phase::Done(
                    IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy),
                ),
                sent => {
                    sent?;
                    Phase::Done(IntroductionStatus::Accepted)
                }
            },
        };
        self.settle_introduction(space, next).await
    }

    async fn settle_introduction(&self, space: SpaceId, phase: Phase) -> Result<()> {
        self.run_changed(move |ctx| {
            if let Some(mut sent) = ctx.tx.get::<Sent>(SENT, space.as_bytes())? {
                sent.phase = phase;
                put_sent(ctx, space, &sent)?;
            }
            Ok(())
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
