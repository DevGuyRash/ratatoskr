//! The inbound pass of a mirror bridge (PRD §17.6 inbound pipeline I1–I3, §17.3 ingest contract).
//!
//! A platform event reaches the bridge only through a source that already authenticated it (a
//! request signature, a bound custodian connection, a mailbox): `VerifiedEvent` cannot be built
//! from unverified bytes. The pass then drops the bridge's own posts, places the event in the
//! attachment's single bridged thread with the trust floor its sender's identity earns, and
//! hands it to the SDK as data. A source's cursor moves past an event only once the SDK holds
//! its receipt, so a crash replays an event into the same receipt, never into a second message.
use crate::bridge::{Bridge, transient};
use crate::dialogue::Dialogue;
use crate::error::mapped;
use crate::ingest::{AttachmentSource, VerifiedEvent};
use crate::registration::Registration;
use crate::{Error, Result};
use rtk_sdk::BlobTransport;
use rtk_types::Outcome;
use std::{collections::BTreeSet, future::Future};

/// What a source hands over.
pub enum Inbound {
    Event(VerifiedEvent),
    #[cfg(feature = "email")]
    Mail(crate::transport::MailboxEvent),
}

/// A pull source of authenticated platform events for one attachment.
pub trait InboundSource: Send + Sync {
    /// Progress marker for one event: opaque to the pass, understood by `commit`.
    type Ack: Send;
    /// The next events after the committed position. A refused event is still returned (as an
    /// error) with its marker, so the position can move past it.
    fn next(
        &self,
        registration: &Registration,
    ) -> impl Future<Output = Result<Vec<(Result<Inbound>, Self::Ack)>>> + Send;
    /// Persist the position after the events up to and including `acks` have their receipts.
    fn commit(
        &self,
        registration: &Registration,
        acks: Vec<Self::Ack>,
    ) -> impl Future<Output = Result<()>> + Send;
}

/// What one inbound pass did for one attachment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InboundReport {
    /// Events sealed into the space.
    pub accepted: usize,
    /// Events dropped, each with the typed reason: the bridge's own posts, bot posts, another
    /// channel, a malformed or unsigned event.
    pub dropped: Vec<Outcome>,
    /// Why the pass stopped before the source ran dry.
    pub deferred: Option<Outcome>,
}

/// The platform account a registration's events come from: what a source's position is kept
/// under, and what an event's own identity is scoped to.
#[cfg(all(any(unix, windows), feature = "custodian-http"))]
pub(crate) fn source_of(registration: &Registration) -> String {
    let config = registration.config();
    format!("{}/{}", config.platform.name(), config.namespace)
}

/// Who a typed operation is proposed for.
enum Proposer {
    /// Whoever this platform account is linked to, if anyone.
    Account(crate::identity::Account),
    /// The member whose own signature carried it.
    #[cfg_attr(not(feature = "email"), allow(dead_code))]
    Member(rtk_types::PrincipalId),
}
/// What became of the operation one platform event typed.
#[derive(serde::Serialize, serde::Deserialize)]
enum Asked {
    /// The proposal as it is said to the space, which may or may not have heard it yet.
    Kept(Dialogue),
    /// It was said, or there was nobody to ask.
    Said,
}
/// Certificates of bound signing keys one attachment keeps.
#[cfg(any(feature = "openpgp", feature = "smime"))]
const KNOWN_CERTIFICATES: usize = 64;

/// Events taken per pass from one source, bounding the time one attachment holds the loop.
const BATCHES: usize = 8;

impl<T> Bridge<T> {
    /// Place one authenticated event in the attachment's space. `Ok(true)` means it was sealed,
    /// `Ok(false)` that the SDK already held its receipt (a replay).
    pub async fn ingest_event<F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        inbound: Inbound,
        files: &F,
        blobs: &B,
    ) -> Result<bool> {
        self.sync(registration).await?;
        if !self.ready(registration.config().id).await? {
            return Err(Outcome::CapabilityAbsent.into());
        }
        self.ingest_ready(registration, inbound, files, blobs).await
    }

    /// The attachment an event belongs to. One connection carries everything said to the bridge's
    /// account, so what a user says in private belongs to the pair the bridge keeps with that
    /// user, and not to the attachment whose turn it is to read.
    async fn addressee(
        &self,
        registration: &Registration,
        event: &VerifiedEvent,
    ) -> Result<Option<Registration>> {
        let message = event.message()?;
        if message.addressed_to(registration.config()) {
            return Ok(None);
        }
        for id in self.attachments().await? {
            let other = self.registration(id).await?;
            if message.addressed_to(other.config())
                && other.is_live(self.clock.now()).await
                && self.ready(id).await?
            {
                return Ok(Some(other));
            }
        }
        Ok(None)
    }

    async fn ingest_ready<F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        inbound: Inbound,
        files: &F,
        blobs: &B,
    ) -> Result<bool> {
        let config = registration.config();
        let now = self.clock.now();
        let ingest = self.ingest(config.id);
        let known = |event_id: String| async move {
            self.endpoint
                .ingest_receipt(config.id, event_id)
                .await
                .map_err(mapped)
        };
        let (outbox, replay, typed) = match inbound {
            Inbound::Event(event) => {
                // A request to start talking is addressed to the bridge itself. It enters no
                // space as a message: the bridge answers it, and nothing a platform user typed
                // is run as anyone's operation.
                if let Ok(message) = event.message()
                    && let Some(operation) = &message.operation
                    && operation.name == crate::start::START
                {
                    return self.accept_start(registration, &event, message).await;
                }
                if let Some(other) = self.addressee(registration, &event).await? {
                    return Box::pin(self.ingest_event(
                        &other,
                        Inbound::Event(event),
                        files,
                        blobs,
                    ))
                    .await;
                }
                let id = event.event_id().to_owned();
                let typed = event.message().ok().and_then(|message| {
                    Some((
                        id.clone(),
                        message.operation?,
                        Proposer::Account(message.account),
                    ))
                });
                let replay = known(id).await?.is_some();
                let outbox = ingest
                    .accept_with_attachments(
                        &self.endpoint,
                        event,
                        &config.namespace,
                        now,
                        config.space,
                        files,
                        blobs,
                    )
                    .await?;
                (outbox, replay, typed)
            }
            #[cfg(feature = "email")]
            Inbound::Mail(mail) => {
                let parsed = self.attributed(registration, &mail, now).await?;
                let taken = ingest
                    .accept_mail_inner(&self.endpoint, mail, config.space, now, blobs, parsed)
                    .await?;
                let command = taken.command.map(|(principal, operation)| {
                    (taken.event_id, operation, Proposer::Member(principal))
                });
                (taken.outbox, taken.replay, command)
            }
        };
        self.client
            .wait_accepted(outbox, crate::bridge::WAIT)
            .await
            .map_err(mapped)?;
        // A typed operation is prose in the space; it becomes a proposal, which whoever may decide
        // it confirms on an enrolled device (PRD §17.6).
        if let Some((event_id, operation, proposer)) = typed {
            self.propose_operation(registration, &event_id, operation, proposer)
                .await?;
        }
        Ok(!replay)
    }

    /// An authenticated request to start talking, kept for the bridge's serving pass.
    async fn accept_start(
        &self,
        registration: &Registration,
        event: &VerifiedEvent,
        message: crate::ingest::InboundMessage,
    ) -> Result<bool> {
        let config = registration.config();
        drop(registration.admit_ingest(self.clock.now()).await?);
        if event.platform() != config.platform {
            return Err(Outcome::TargetMismatch.into());
        }
        let text = message
            .operation
            .as_ref()
            .and_then(|operation| operation.args.get("text"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        self.record_start(registration, event.event_id(), message.account, text)
            .await?;
        Ok(true)
    }

    async fn propose_operation(
        &self,
        registration: &Registration,
        event_id: &str,
        operation: crate::identity::Operation,
        proposer: Proposer,
    ) -> Result<()> {
        let config = registration.config();
        // Kept before it is said, and said again as it was kept: a bridge that stopped in between
        // asks for the same proposal, which is confirmed and runs once.
        let marker = crate::store::key("operation-asked", &(config.id, event_id))?;
        let ask = match self.store.get::<Asked>(marker.clone()).await? {
            Some(Asked::Said) => return Ok(()),
            Some(Asked::Kept(ask)) => Some(ask),
            None => {
                let ask = self.operation_ask(config, operation, proposer).await?;
                if let Some(ask) = &ask {
                    self.store
                        .put(marker.clone(), Asked::Kept(ask.clone()))
                        .await?;
                }
                ask
            }
        };
        if let Some(ask) = ask {
            crate::dialogue::send(&self.endpoint, &self.client, config.space, &ask).await?;
            crate::bridge::boundary("bridge.operation.said")?;
        }
        self.store.put(marker, Asked::Said).await
    }

    /// Whom to ask for `operation`, and what; nothing where nobody may decide it.
    async fn operation_ask(
        &self,
        config: &crate::registration::Config,
        operation: crate::identity::Operation,
        proposer: Proposer,
    ) -> Result<Option<Dialogue>> {
        // Whoever can confirm it for themselves does. An account linked to nobody, or to someone
        // with no enrolled device, cannot: the approvers the space's policy names are asked
        // instead (PRD §17.6, §6.9), and where it names none the operation lapses.
        let mut approvers = BTreeSet::new();
        let mut asked_by = None;
        let principal = match proposer {
            Proposer::Member(principal) => Some(principal),
            Proposer::Account(account) => {
                let link = self.identities().linked(&account).await?;
                match link {
                    Some(link) if self.can_decide(&link).await => Some(link.principal),
                    link => {
                        let mut excluded = vec![self.principal().await?];
                        excluded.extend(link.map(|link| link.principal));
                        approvers = self
                            .endpoint
                            .approvers(config.space, excluded)
                            .await
                            .map_err(mapped)?;
                        asked_by = Some(account);
                        approvers.first().copied()
                    }
                }
            }
        };
        let Some(principal) = principal else {
            return Ok(None);
        };
        let proposal = self
            .identities()
            .propose_operation(
                Some(principal),
                operation,
                asked_by,
                self.clock.now(),
                &mut rtk_crypto::OsRng,
            )
            .await?;
        Ok(Some(Dialogue::OperationProposal {
            registration: config.id,
            proposal,
            approvers,
        }))
    }

    /// A mail as its own signature attributes it (PRD §17.6 "Email", §4.11). A valid OpenPGP or
    /// S/MIME signature by a key that a live mail-signing binding of a member names makes it that
    /// member's. Mail with no signature, one this build cannot check, one that does not verify or
    /// one by a key nobody here has bound is what unsigned mail is: `bridge-asserted`. So is one
    /// signed too long ago or for other recipients, which says so. Only a
    /// fault in reading a binding that may exist defers it, so an outage never costs a member
    /// their name.
    #[cfg(feature = "email")]
    async fn attributed(
        &self,
        registration: &Registration,
        mail: &crate::transport::MailboxEvent,
        now: rtk_types::Timestamp,
    ) -> Result<crate::email::ReceivedMail> {
        let parsed = crate::email::ReceivedMail::parse(&mail.mime)?;
        #[cfg(not(any(feature = "openpgp", feature = "smime")))]
        {
            let _ = (registration, now);
            Ok(parsed)
        }
        #[cfg(any(feature = "openpgp", feature = "smime"))]
        {
            use crate::email::SignedMail;
            let config = registration.config();
            let Ok(Some(signed)) = SignedMail::find(&mail.mime) else {
                return Ok(parsed);
            };
            // Certificates of keys members have already signed with, and the one the attacher
            // gave for relay-sealed mail: a mail need not carry its certificate every time.
            let certificates_key = crate::store::key("mail-certificates", &config.id)?;
            let mut known: Vec<String> = self
                .store
                .get(certificates_key.clone())
                .await?
                .unwrap_or_default();
            if let Some(certificate) = self
                .store
                .get::<String>(crate::store::key("relay-certificate", &config.id)?)
                .await?
            {
                known.push(certificate);
            }
            let key = {
                let (mime, known) = (mail.mime.clone(), known.clone());
                self.store
                    .compute(move || {
                        let key = signed.key(&mime, &known, now);
                        (signed, key)
                    })
                    .await?
            };
            let (signed, Ok(key)) = key else {
                return Ok(parsed);
            };
            let holder = self
                .endpoint
                .mail_signing_holder(
                    config.space,
                    key.id,
                    vec![config.registrant],
                    self.kt.as_ref(),
                )
                .await
                .map_err(mapped)?;
            let Some(holder) = holder else {
                return Ok(parsed);
            };
            if key.expires.is_some_and(|expires| now >= expires)
                || holder.expires_at.is_none_or(|expires| now >= expires)
            {
                return Ok(parsed);
            }
            if let Some(certificate) = key.certificate
                && !known.contains(&certificate)
            {
                // Only certificates of bound keys are kept, so strangers cannot fill this.
                known.push(certificate);
                let excess = known.len().saturating_sub(KNOWN_CERTIFICATES);
                known.drain(..excess);
                self.store.put(certificates_key, known).await?;
            }
            parsed.signed_by(
                &mail.mime,
                &signed,
                key.signed_at,
                holder.principal,
                &mail.namespace,
                now,
            )
        }
    }

    /// Pull from `source` and seal what it yields. A fault in one event never stops the pass:
    /// a definite refusal drops that event, and only a transient fault (the broker, a custodian
    /// connection) ends the pass early, leaving the source position before the event that met it.
    pub async fn inbound_pass<S: InboundSource, F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        source: &S,
        files: &F,
        blobs: &B,
    ) -> Result<InboundReport> {
        let mut report = InboundReport::default();
        self.sync(registration).await?;
        drop(registration.admit_ingest(self.clock.now()).await?);
        if !self.ready(registration.config().id).await? {
            return Ok(report);
        }
        'batches: for _ in 0..BATCHES {
            let batch = match source.next(registration).await {
                Ok(batch) => batch,
                Err(error) => {
                    report.deferred = Some(error.0);
                    break;
                }
            };
            if batch.is_empty() {
                break;
            }
            let mut acks = Vec::with_capacity(batch.len());
            for (inbound, ack) in batch {
                match inbound {
                    Err(Error(outcome)) => report.dropped.push(outcome),
                    Ok(inbound) => {
                        match self.ingest_ready(registration, inbound, files, blobs).await {
                            Ok(_) => report.accepted += 1,
                            Err(error) if transient(&error.0) => {
                                report.deferred = Some(error.0);
                                source.commit(registration, acks).await?;
                                break 'batches;
                            }
                            // The bridge's own post, a bot, another channel or a malformed event:
                            // nothing about it enters the space, and the source moves on.
                            Err(error) => report.dropped.push(error.0),
                        }
                    }
                }
                acks.push(ack);
            }
            source.commit(registration, acks).await?;
        }
        Ok(report)
    }
}
