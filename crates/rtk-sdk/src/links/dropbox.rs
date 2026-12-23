//! Drop boxes on the endpoint (PRD §13.5, §13.8): the receiver that screens deposits into its
//! space as `external` messages, the hand-off for secret deposits, and the poster's side.
//!
//! The receiving endpoint is the link's creator. It polls the broker for deposits waiting on
//! its boxes ([`rtk_links::deposits`]), opens a plain deposit with the receiver key it kept,
//! applies the creator's own authority and consent, and answers with a message already sealed
//! to the space's group. That message is held in the outbox until the broker reports the
//! redemption committed (so a deposit never reaches the space without its receipt), then sent
//! and reported back as landed. A secret deposit is never opened here: [`BrokerClient::
//! pending_secret_deposits`] hands the task to the endpoint's custodian, and [`BrokerClient::
//! hold_secret_deposit`] screens the notice of what the custodian now holds.
use super::{
    Saved, mapped, open::DropBoxInfo, private_get, private_put, saved, semantic_declaration,
    serving_cause,
};
use crate::endpoint::Ctx;
use crate::{BrokerClient, Compose, Endpoint, Result, SdkError};
use rtk_links::{
    LinkVerb,
    deposits::{
        self, DepositLanded, DepositPoll, DepositReject, DepositResult, DepositScreen,
        DepositStatus,
    },
    dropbox::{Deposit, DepositScreen as Receipt, DepositorAuthorization, ScreenedDeposit},
    machine::{Declaration, DropReceiver},
};
use rtk_proto::{Payload, Signed};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The private receiver key of a plain drop box (an `age` identity), kept sealed locally.
const RECEIVER_KEY: &str = "link-receiver-key";
/// A screened deposit held for the broker's receipt.
const LANDING: &str = "link-deposit-landing";
/// The verified descriptor of a drop box this endpoint opened, and the bearer factor in it.
pub(super) const DESCRIPTOR: &str = "link-drop-descriptor";
const FACTOR: &str = "link-drop-factor";
const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// Landings one endpoint holds at once.
const MAX_LANDINGS: usize = 128;
/// The most ciphertext one deposit carries.
pub const MAX_CIPHERTEXT: usize = 700 * 1024;

#[derive(Clone, Serialize, Deserialize)]
struct Landing {
    task: deposits::DepositTask,
    outbox: crate::OutboxId,
    screened: ScreenedDeposit,
    released: bool,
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

/// Whether the ordinary outbox must keep `outbox` back: it is a screened deposit the broker has
/// not yet receipted.
pub(crate) fn holds_send(ctx: &Ctx<'_>, outbox: crate::OutboxId) -> Result<bool> {
    Ok(ctx
        .tx
        .scan::<Landing>(LANDING, &[])?
        .into_iter()
        .any(|(_, landing)| landing.outbox == outbox && !landing.released))
}

fn poster(link: LinkId) -> String {
    format!(
        "link:{}",
        data_encoding::BASE32_NOPAD.encode(link.as_bytes())
    )
}

fn capability(level: LinkLevel) -> Result<CapabilityId> {
    rtk_links::endpoint::capability(level)
        .parse()
        .map_err(|_| SdkError::Outcome(Outcome::CapabilityAbsent))
}

/// The task is for a box this endpoint created and may still serve.
fn creator_task(ctx: &Ctx<'_>, task: &deposits::DepositTask) -> Result<Saved> {
    let d = &task.declaration;
    let state = saved(ctx, d.link)?;
    let me = ctx.principal()?;
    if semantic_declaration(d) != state.draft
        || d.verb != LinkVerb::Post
        || d.receiver.as_ref().is_none_or(|r| r.principal != me)
        || task.deposit.link != d.link
        || task.deposit.receiver != d.creator
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if serving_cause(ctx, d)?.is_some() {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(state)
}

/// The creator's consent to receive from a stranger through its own box. Creating the box
/// invited the contact, so the defaults that guard against unsolicited strangers (an agent's
/// `deny`, a human's `ask`) do not apply: only a rule of the creator's own manifest that
/// refuses strangers in this space, or the authenticated `depositor` of a secret, ends it (§12.9:
/// consent only subtracts).
fn consents(ctx: &Ctx<'_>, d: &Declaration, depositor: Option<PrincipalId>) -> Result<()> {
    let record = crate::space::load(ctx.tx, d.space)?;
    let (manifest, _) = crate::ops::consent_config(ctx.tx)?;
    let refused = |action: rtk_proto::ConsentAction| {
        manifest.as_ref().is_some_and(|manifest| {
            manifest.rules.iter().any(|rule| {
                rule.action() == action
                    && rule.decision() == rtk_proto::ConsentDecision::Deny
                    && rule.expiry().is_none_or(|expiry| ctx.now <= expiry)
                    && match rule.subject() {
                        rtk_proto::ConsentSubject::Anyone | rtk_proto::ConsentSubject::Unknown => {
                            true
                        }
                        rtk_proto::ConsentSubject::Principal(refused) => {
                            depositor == Some(*refused)
                        }
                        _ => false,
                    }
                    && match rule.scope() {
                        rtk_proto::ConsentScope::Global => true,
                        rtk_proto::ConsentScope::Space(space) => space == d.space,
                        rtk_proto::ConsentScope::Thread(space, thread) => {
                            space == d.space && thread == record.main_thread
                        }
                    }
            })
        })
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

/// Seal `payload` as the deposit's message, prepared but held, with the signed receipt the
/// broker verifies.
fn hold_message(
    ctx: &mut Ctx<'_>,
    task: deposits::DepositTask,
    payload: Payload,
    importer: Option<PrincipalId>,
) -> Result<Landing> {
    let d = task.declaration.clone();
    let record = crate::space::load(ctx.tx, d.space)?;
    let mut compose = Compose::new(d.space, record.main_thread, payload);
    compose.wake = WakeLevel::None;
    compose.request = Some(crate::outbox::RequestHeader {
        request_id: task.request,
        parent: None,
        op_class: OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    let outbox = crate::outbox::queue(ctx, compose)?;
    crate::outbox::prepare_space(ctx, d.space)?;
    let entry = crate::outbox::load(ctx.tx, outbox)?.ok_or(Outcome::JournalUnavailable)?;
    let crate::outbox::EntryState::Prepared { header, mls, .. } = entry.state else {
        return Err(Outcome::Overloaded.into());
    };
    let receipt = Signed::sign(
        Receipt {
            link: d.link,
            deposit_digest: task.deposit.digest().map_err(mapped)?,
            receiver: ctx.principal()?,
            device: ctx.inner.device,
            poster: poster(d.link),
            importer,
            origin: importer.map(|_| rtk_proto::IngestOrigin::Import),
            trust_floor: "external".into(),
            message_digest: rtk_proto::tagged_digest(
                "ratatoskr.dropbox.message/1",
                &(&header, &mls),
            )?,
        },
        ctx.inner.keys().signing(),
    )?;
    let screened = ScreenedDeposit {
        receipt,
        header,
        ciphertext: mls,
    };
    screened
        .verify(&d, &task.deposit, &ctx.identity()?.certificate.statement)
        .map_err(mapped)?;
    let landing = Landing {
        task,
        outbox,
        screened,
        released: false,
    };
    ctx.tx.put(LANDING, &landing.task.id, &landing)?;
    Ok(landing)
}

/// Verify a depositor's authorization of exactly this sealed ciphertext against the certificate
/// this endpoint holds for it; nothing the poster supplied is trusted.
fn verify_depositor(
    deposit: &Deposit,
    authorization: &Signed<DepositorAuthorization>,
    certificate: &rtk_proto::DeviceCertificate,
) -> Result<()> {
    let a = authorization.verify(&certificate.device_key)?;
    if !deposit.secret
        || Some(a.depositor) != deposit.depositor
        || a.depositor != certificate.principal
        || a.device != certificate.device
        || a.link != deposit.link
        || a.digest != deposit.digest().map_err(mapped)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

impl BrokerClient {
    /// One pass over the deposits waiting on this endpoint's plain drop boxes, and over the
    /// landings in flight. A fault in one deposit never stops the pass.
    pub async fn drive_deposits(&self) -> Result<()> {
        // A fault in releasing the screened deposits never keeps the next ones from screening.
        let released = self.release_deposits().await.map(drop);
        let screened = self.screen_deposits().await;
        released.and(screened)
    }

    /// Screen the plain deposits waiting in this endpoint's spaces: open each, check the
    /// creator's authority and consent, hold the resulting message and offer it to the broker.
    /// The message is sent only by [`BrokerClient::release_deposits`], once the broker commits.
    pub async fn screen_deposits(&self) -> Result<()> {
        // Poll each space with a live plain drop box once, regardless of the number
        // of unrelated spaces the creator belongs to.
        let spaces: std::collections::BTreeSet<_> = self
            .live_links()
            .await?
            .into_iter()
            .filter(|d| d.verb == LinkVerb::Post && d.receiver.as_ref().is_some_and(|r| !r.secret))
            .map(|d| d.space)
            .collect();
        for space in spaces {
            let tasks = match self.poll_deposits(space).await {
                Ok(tasks) => tasks,
                Err(error) => {
                    tracing::debug!(outcome = %error.outcome(), "drop box poll deferred");
                    continue;
                }
            };
            for task in tasks.into_iter().filter(|task| !task.deposit.secret) {
                if let Err(error) = self.screen_plain(task).await {
                    tracing::debug!(outcome = %error.outcome(), "drop box deposit deferred");
                }
            }
        }
        Ok(())
    }

    async fn poll_deposits(&self, space: SpaceId) -> Result<Vec<deposits::DepositTask>> {
        let frame = self
            .domain_request(
                // Every level's handler serves the same ops; L1 carries them.
                capability(LinkLevel::L1)?,
                deposits::POLL.into(),
                DepositPoll { space },
            )
            .await?;
        let tasks: Vec<deposits::DepositTask> = rtk_codec::from_slice(&frame.body)?;
        if tasks.len() > deposits::MAX_TASKS || tasks.iter().any(|t| t.declaration.space != space) {
            return Err(Outcome::Malformed.into());
        }
        Ok(tasks)
    }

    /// Refuse one waiting deposit for good: a plain one this endpoint cannot accept, or a secret
    /// one its custodian would not import. Nothing is redeemed, and a waiting poster is told.
    pub async fn reject_deposit(
        &self,
        task: &deposits::DepositTask,
        outcome: Outcome,
    ) -> Result<()> {
        self.domain_request(
            capability(task.declaration.level)?,
            deposits::REJECT.into(),
            DepositReject {
                space: task.declaration.space,
                link: task.declaration.link,
                task: task.id,
                outcome,
            },
        )
        .await?;
        Ok(())
    }

    /// Screen one plain deposit: open it, check the creator's authority and consent, hold the
    /// resulting message and send it to the broker for the poster's open request. A deposit the
    /// creator's rules refuse, or that does not open, is rejected; a fault here or in what this
    /// endpoint knows leaves it waiting.
    async fn screen_plain(&self, task: deposits::DepositTask) -> Result<()> {
        let refused = task.clone();
        let screened = self
            .endpoint
            .run_changed(move |ctx| {
                if let Some(existing) = ctx.tx.get::<Landing>(LANDING, &task.id)? {
                    return Ok(Ok(existing));
                }
                if ctx.tx.scan::<Landing>(LANDING, &[])?.len() >= MAX_LANDINGS {
                    return Err(Outcome::Overloaded.into());
                }
                let d = task.declaration.clone();
                creator_task(ctx, &task)?;
                if d.receiver.as_ref().is_none_or(|r| r.secret) {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Err(error) = consents(ctx, &d, None) {
                    return match error.outcome() {
                        outcome @ (Outcome::DeclinedByRecipientPolicy | Outcome::PolicyDenied) => {
                            Ok(Err(outcome))
                        }
                        _ => Err(error),
                    };
                }
                let key = private_get(ctx, RECEIVER_KEY, d.link)?.ok_or(Outcome::PolicyDenied)?;
                let receiver = deposits::ReceiverIdentity::parse(&key).map_err(mapped)?;
                let content = match receiver.open(&d, &task.deposit) {
                    Ok(content) => content,
                    Err(error) => return Ok(Err(error.outcome())),
                };
                let digest = task.deposit.digest().map_err(mapped)?;
                let payload = Payload::External(rtk_proto::ExternalPayload {
                    source: poster(d.link),
                    event_id: data_encoding::HEXLOWER.encode(&digest),
                    content: content.to_vec(),
                    received_at: ctx.now,
                });
                hold_message(ctx, task, payload, None).map(Ok)
            })
            .await?;
        match screened {
            Ok(landing) => self.send_screened(&landing).await,
            Err(outcome) => self.reject_deposit(&refused, outcome).await,
        }
    }

    async fn send_screened(&self, landing: &Landing) -> Result<()> {
        self.domain_request(
            capability(landing.task.declaration.level)?,
            deposits::SCREEN.into(),
            DepositScreen {
                space: landing.task.declaration.space,
                link: landing.task.declaration.link,
                task: landing.task.id,
                screened: landing.screened.clone(),
            },
        )
        .await?;
        Ok(())
    }

    /// Release or retire each landing according to the broker's word: the held message is sent
    /// only after the redemption is committed, and dropped if the deposit failed or the send was
    /// given up on. Returns how many screened deposits still wait.
    pub async fn release_deposits(&self) -> Result<usize> {
        let landings = self
            .endpoint
            .run(|ctx| ctx.tx.scan::<Landing>(LANDING, &[]))
            .await?;
        for (key, mut landing) in landings {
            let result: Result<()> = async {
                let task = &landing.task;
                let frame = self
                    .domain_request(
                        capability(task.declaration.level)?,
                        deposits::STATUS.into(),
                        DepositStatus {
                            space: task.declaration.space,
                            link: task.declaration.link,
                            task: task.id,
                        },
                    )
                    .await?;
                match rtk_codec::from_slice::<DepositResult>(&frame.body)? {
                    DepositResult::Pending => {
                        // The poster's request may have been restored after a disconnect;
                        // the exact prepared bytes are offered again, never a second message.
                        let _ = self.send_screened(&landing).await;
                    }
                    DepositResult::Failed(outcome) => {
                        if landing.released {
                            return Err(Outcome::OutcomeUnknown { reason: None }.into());
                        }
                        let outbox = landing.outbox;
                        self.endpoint
                            .run_changed(move |ctx| {
                                let mut entry = crate::outbox::load(ctx.tx, outbox)?
                                    .ok_or(Outcome::JournalUnavailable)?;
                                match entry.state {
                                    crate::outbox::EntryState::Accepted { .. } => {
                                        return Err(Outcome::OutcomeUnknown { reason: None }.into());
                                    }
                                    crate::outbox::EntryState::Failed(_) => {}
                                    _ => {
                                        crate::outbox::unlink_refused(ctx, &entry)?;
                                        entry.state = crate::outbox::EntryState::Failed(outcome);
                                        crate::outbox::store(ctx.tx, &entry)?;
                                        crate::outbox::forget_body(ctx.tx, entry.id.key())?;
                                    }
                                }
                                ctx.tx.delete(LANDING, &key)
                            })
                            .await?;
                    }
                    DepositResult::Committed { receipt, .. } => {
                        let verified = receipt.clone();
                        self.endpoint
                            .run(move |ctx| {
                                verified.verify(&ctx.inner.trust.broker)?;
                                Ok(())
                            })
                            .await?;
                        landing.released = true;
                        let copy = landing.clone();
                        let store_key = key.clone();
                        self.endpoint
                            .run_changed(move |ctx| ctx.tx.put(LANDING, &store_key, &copy))
                            .await?;
                        self.flush();
                        if let Err(error) = self.wait_accepted(landing.outbox, WAIT).await {
                            // A send this endpoint has given up on is never landed.
                            if matches!(
                                self.endpoint.outbox_status(landing.outbox).await?,
                                crate::OutboxStatus::Failed(_)
                            ) {
                                let done = key.clone();
                                self.endpoint
                                    .run_changed(move |ctx| ctx.tx.delete(LANDING, &done))
                                    .await?;
                            }
                            return Err(error);
                        }
                        let outbox = landing.outbox;
                        let annotation = self
                            .endpoint
                            .run(move |ctx| {
                                match crate::outbox::load(ctx.tx, outbox)?
                                    .ok_or(Outcome::JournalUnavailable)?
                                    .state
                                {
                                    crate::outbox::EntryState::Accepted { annotation, .. } => {
                                        Ok(annotation)
                                    }
                                    _ => Err(Outcome::JournalUnavailable.into()),
                                }
                            })
                            .await?;
                        if let Err(error) = self
                            .domain_request(
                                capability(task.declaration.level)?,
                                deposits::LANDED.into(),
                                DepositLanded {
                                    space: task.declaration.space,
                                    link: task.declaration.link,
                                    task: task.id,
                                    annotation,
                                },
                            )
                            .await
                            // The message is in the space; a job the broker will never
                            // record it against is nothing to keep retrying.
                            && error.outcome() != Outcome::NotFound
                        {
                            return Err(error);
                        }
                        let done = key.clone();
                        self.endpoint
                            .run_changed(move |ctx| ctx.tx.delete(LANDING, &done))
                            .await?;
                    }
                }
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(outcome = %error.outcome(), "link deposit landing deferred");
            }
        }
        self.endpoint
            .run(|ctx| Ok(ctx.tx.scan::<Landing>(LANDING, &[])?.len()))
            .await
    }
}

// The hand-off for secret deposits (PRD §13.5, §7.11). The endpoint never holds the value: it
// is sealed to the receiver's custodian key and imported by the custodian. An import is usable
// only after its creator's activation, so a deposit becomes the receiver's when the custodian
// holds it: the room then gets a notice naming the pending activation, the poster gets the
// redemption receipt, and the sealed secret itself follows from the activation. The steps, in
// order, are what a custodian drives:
//
//   1. `pending_secret_deposits()`      the tasks waiting, each carrying the sealed deposit and
//                                       the depositor's signed authorization;
//   2. `secret_depositor(&task)`        the depositor's current device certificate from this
//                                       endpoint's own authenticated facts, for the custodian's
//                                       import policy (never a certificate the poster sent);
//   3. `hold_secret_deposit(task, ..)`  once the custodian holds the import, screen the notice
//                                       and offer it to the broker; or `reject_deposit`.
impl BrokerClient {
    /// The secret deposits waiting on this endpoint's live secret boxes (at most
    /// [`deposits::MAX_TASKS`] in each space).
    pub async fn pending_secret_deposits(&self) -> Result<Vec<deposits::DepositTask>> {
        let spaces: std::collections::BTreeSet<_> = self
            .live_links()
            .await?
            .into_iter()
            .filter(|d| d.verb == LinkVerb::Post && d.receiver.as_ref().is_some_and(|r| r.secret))
            .map(|d| d.space)
            .collect();
        let mut tasks = Vec::new();
        for space in spaces {
            tasks.extend(
                self.poll_deposits(space)
                    .await?
                    .into_iter()
                    .filter(|task| task.deposit.secret),
            );
        }
        Ok(tasks)
    }

    /// The depositor's certificate, resolved from this endpoint's own facts: the task is for a
    /// secret box this endpoint created and may serve, and the depositor's authorization
    /// verifies against a device the endpoint knows to be the depositor's.
    pub async fn secret_depositor(
        &self,
        task: &deposits::DepositTask,
    ) -> Result<rtk_proto::DeviceCertificate> {
        let task = task.clone();
        self.endpoint
            .run(move |ctx| {
                creator_task(ctx, &task)?;
                let d = &task.declaration;
                if d.receiver.as_ref().is_none_or(|r| !r.secret) {
                    return Err(Outcome::PolicyDenied.into());
                }
                let authorization = task.authorization.as_ref().ok_or(Outcome::PolicyDenied)?;
                let facts = crate::facts::load(ctx.tx, authorization.statement.depositor)?
                    .ok_or(Outcome::PolicyInputStale)?;
                let certificate = facts
                    .chain
                    .iter()
                    .map(|entry| entry.certificate.statement.clone())
                    .find(|certificate| certificate.device == authorization.statement.device)
                    .ok_or(Outcome::PolicyInputStale)?;
                crate::facts::device_key(
                    ctx.tx,
                    ctx.now,
                    &ctx.inner.trust,
                    certificate.principal,
                    certificate.device,
                )?;
                task.deposit.check(d).map_err(mapped)?;
                verify_depositor(&task.deposit, authorization, &certificate)?;
                Ok(certificate)
            })
            .await
    }

    /// Screen a secret deposit the custodian now holds pending activation. The room's notice
    /// names the depositor, the handle and the activation `proposal`, never the value; it is
    /// sent once the broker commits the redemption, which `drive_deposits` completes.
    pub async fn hold_secret_deposit(
        &self,
        task: deposits::DepositTask,
        certificate: rtk_proto::DeviceCertificate,
        name: String,
        proposal: rtk_types::ProposalId,
    ) -> Result<()> {
        let refused = task.clone();
        let landing = self
            .endpoint
            .run_changed(move |ctx| {
                if let Some(existing) = ctx.tx.get::<Landing>(LANDING, &task.id)? {
                    return Ok(Ok(existing));
                }
                if ctx.tx.scan::<Landing>(LANDING, &[])?.len() >= MAX_LANDINGS {
                    return Err(Outcome::Overloaded.into());
                }
                let d = task.declaration.clone();
                creator_task(ctx, &task)?;
                let authorization = task.authorization.as_ref().ok_or(Outcome::PolicyDenied)?;
                verify_depositor(&task.deposit, authorization, &certificate)?;
                let depositor = Some(certificate.principal);
                if let Err(error) = consents(ctx, &d, depositor) {
                    return match error.outcome() {
                        outcome @ (Outcome::DeclinedByRecipientPolicy | Outcome::PolicyDenied) => {
                            Ok(Err(outcome))
                        }
                        _ => Err(error),
                    };
                }
                let importer = task.deposit.depositor;
                let digest = task.deposit.digest().map_err(mapped)?;
                let text = format!(
                    "Sealed secret {name:?} deposited by {} is held by the receiver's custodian. \
                     It is not usable until its creator activates {proposal}",
                    certificate.principal
                );
                let payload = Payload::External(rtk_proto::ExternalPayload {
                    source: poster(d.link),
                    event_id: data_encoding::HEXLOWER.encode(&digest),
                    content: text.into_bytes(),
                    received_at: ctx.now,
                });
                hold_message(ctx, task, payload, importer).map(Ok)
            })
            .await?;
        match landing {
            Ok(landing) => self.send_screened(&landing).await,
            Err(outcome) => self.reject_deposit(&refused, outcome).await,
        }
    }
}

impl Endpoint {
    /// Post a deposit to a drop box this endpoint opened ([`BrokerClient::open_drop_box`]),
    /// authenticated by the box's bearer factor and, for a secret box, by this device's
    /// signature over the sealed ciphertext. `ciphertext` is the age file sealed to the box's
    /// receiver key (for a secret box, the receiver's custodian key). Returns where the broker
    /// sequenced the deposit.
    pub async fn post_deposit(
        &self,
        link: LinkId,
        ciphertext: Vec<u8>,
        request_id: RequestId,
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
                    rtk_codec::to_vec(&deposits::SecretDepositSubmission {
                        deposit,
                        authorization,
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
            "x-rtk-request-id",
            http::HeaderValue::from_str(&request_id.to_string())
                .map_err(|_| SdkError::from(Outcome::Malformed))?,
        );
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
        if !answer.status.is_success()
            || answer
                .headers
                .get(http::header::CONTENT_TYPE)
                .is_some_and(|kind| kind.as_bytes() == deposits::PENDING_CONTENT.as_bytes())
        {
            return Err(Outcome::OutcomeUnknown { reason: None }.into());
        }
        let committed: deposits::DepositCommitted = rtk_codec::from_slice(&answer.body)?;
        self
            .run(move |ctx| {
                let annotation = committed.annotation.verify(&ctx.inner.trust.broker)?;
                let receipt = committed.receipt.verify(&ctx.inner.trust.broker)?;
                if annotation.seq.0 == 0
                    || !matches!(receipt.subject(), rtk_proto::ReceiptSubject::Link { link: found, .. } if *found == link)
                {
                    return Err(Outcome::TargetMismatch.into());
                }
                Ok(committed.annotation)
            })
            .await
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
