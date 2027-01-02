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
use crate::identity::TypedBy;
use crate::ingest::StoredEvent;
use crate::ingest::{AttachmentSource, VerifiedEvent};
use crate::registration::Registration;
use crate::routing::{CHOOSE, Route};
use crate::store::{delete, get, key, put, scan_after};
use crate::{Error, Result};
use rtk_env::log::{Step, note};
use rtk_sdk::BlobTransport;
use rtk_types::Outcome;
use rtk_types::SpaceId;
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
    /// Forget a device dedicated to an ended attachment.
    fn retire(&self, _registration: &Registration) -> impl Future<Output = Result<()>> + Send {
        async { Err(Outcome::CapabilityAbsent.into()) }
    }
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
pub(crate) fn source_of(registration: &Registration) -> String {
    let config = registration.config();
    if config.matrix_relay() {
        return format!("matrix/{}", config.id);
    }
    format!("{}/{}", config.platform.name(), config.namespace)
}

/// Who a typed operation is proposed for.
enum Proposer {
    /// Whoever this platform account is linked to, if anyone.
    Account(crate::identity::Account),
    /// The member whose own signature carried it, in a mail from this address.
    #[cfg_attr(not(feature = "email"), allow(dead_code))]
    Member(rtk_types::PrincipalId, crate::identity::Account),
    /// Whoever wrote a mail that claims to be from this address and that no member signed.
    #[cfg_attr(not(feature = "email"), allow(dead_code))]
    Claimed(crate::identity::Account),
}
/// Where a mail belongs.
#[cfg(feature = "email")]
enum MailRoute {
    /// The space whose attachment reads the mailbox.
    Here,
    Pair(Box<Registration>),
    /// Kept as a request to the bridge.
    Taken,
}
/// What became of the operation one platform event typed.
#[derive(serde::Serialize, serde::Deserialize)]
enum Asked {
    /// The proposal as it is said to the space, which may or may not have heard it yet.
    Kept(Box<Dialogue>),
    /// It was said, or there was nobody to ask.
    Said,
}
/// Operations that may wait for the approvers at once, from everybody who cannot decide for
/// themselves together and from one account, so that no stranger can flood the approvers. All
/// mails nobody signed count as one account's.
const MAX_WAITING: usize = 16;
const MAX_WAITING_ONE: usize = 3;
/// An operation that waits for the approvers.
#[derive(serde::Serialize, serde::Deserialize)]
struct Waiting {
    proposal: rtk_types::ProposalId,
    typed_by: TypedBy,
    until: rtk_types::Timestamp,
}
fn waiting_key(registration: rtk_types::RegistrationId) -> Result<Vec<u8>> {
    crate::store::key("operations-waiting", &registration)
}
/// Certificates of bound signing keys one attachment keeps.
#[cfg(any(feature = "openpgp", feature = "smime"))]
const KNOWN_CERTIFICATES: usize = 64;

/// Events taken per pass from one source, bounding the time one attachment holds the loop.
const BATCHES: usize = 8;

/// Only time awaiting file downloads counts. Polling, sealing and waiting
/// for the broker must not consume the other rooms' download allowance.
pub(crate) struct Downloads<'a, F> {
    source: &'a F,
    left: tokio::sync::Mutex<std::time::Duration>,
}
impl<'a, F> Downloads<'a, F> {
    pub(crate) fn new(source: &'a F) -> Self {
        Self {
            source,
            left: tokio::sync::Mutex::new(std::time::Duration::from_secs(2)),
        }
    }
}
impl<F: AttachmentSource> AttachmentSource for Downloads<'_, F> {
    async fn fetch(
        &self,
        file: &crate::ingest::IncomingFile,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut left = self.left.lock().await;
        if left.is_zero() {
            return Err(Outcome::TargetUnavailable.into());
        }
        let start = tokio::time::Instant::now();
        let answer = tokio::time::timeout(*left, self.source.fetch(file)).await;
        *left = left.saturating_sub(start.elapsed());
        answer.unwrap_or_else(|_| Err(Outcome::TargetUnavailable.into()))
    }
}

impl<T> Bridge<T> {
    /// Place one authenticated event in the attachment's space. `Ok(true)` means it was sealed,
    /// `Ok(false)` that the SDK already held its receipt (a replay).
    pub async fn ingest_event<F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        inbound: Inbound,
        files: &F,
        blobs: &B,
    ) -> Result<bool>
    where
        T: crate::outbound::PlatformTransport,
    {
        self.sync(registration).await?;
        if !self.ready(registration.config().id).await? {
            return Err(Outcome::CapabilityAbsent.into());
        }
        let client = self.client_for(registration.config().space).await?;
        if !std::sync::Arc::ptr_eq(&client, &self.client) {
            return self
                .ingest_ready(registration, inbound, files, client.as_ref())
                .await;
        }
        self.ingest_ready(registration, inbound, files, blobs).await
    }

    /// What was said before `registration` was adopted was not said to the space it is for: the
    /// attachment was approved for what comes, and the bridge's place on the platform is older.
    async fn since_adoption(
        &self,
        registration: &Registration,
        event: &VerifiedEvent,
    ) -> Result<()> {
        match event.said_by() {
            Some(said) => self.after_adoption(registration, said).await,
            None => Ok(()),
        }
    }
    async fn after_adoption(
        &self,
        registration: &Registration,
        said: rtk_types::Timestamp,
    ) -> Result<()> {
        let adopted: Option<rtk_types::Timestamp> = self
            .store
            .get(crate::store::key("adopted-at", &registration.config().id)?)
            .await?;
        if adopted.is_some_and(|adopted| said < adopted) {
            note!(
                Refused,
                Step::Bridge,
                "said on the platform before the attachment was adopted",
                registration = registration.config().id
            );
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }

    async fn ingest_ready<F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        inbound: Inbound,
        files: &F,
        blobs: &B,
    ) -> Result<bool>
    where
        T: crate::outbound::PlatformTransport,
    {
        let chosen;
        let registration = match &inbound {
            #[cfg(feature = "email")]
            Inbound::Mail(mail) => {
                match Box::pin(self.route_mail(registration, mail)).await? {
                    MailRoute::Here => registration,
                    MailRoute::Pair(pair) => {
                        chosen = *pair;
                        &chosen
                    }
                    // It asked something of the bridge itself.
                    MailRoute::Taken => return Ok(true),
                }
            }
            Inbound::Event(event) => {
                let message = event.message()?;
                if message
                    .operation
                    .as_ref()
                    .is_some_and(|op| crate::start::asks_the_bridge(&op.name))
                {
                    self.since_adoption(registration, event).await?;
                    return self.accept_start(registration, event, message).await;
                }
                let route = self.route(event, &message, None).await?;
                let id = match route {
                    Route::Deliver(id) | Route::Prompt(id) => id,
                };
                let destination = if id == registration.config().id {
                    registration
                } else {
                    chosen = self.registration(id).await?;
                    self.sync(&chosen).await?;
                    if chosen.ended(self.clock.now()).await?
                        && let Some(outbox) = self
                            .endpoint
                            .ingest_receipt(id, event.event_id().to_owned())
                            .await
                            .map_err(mapped)?
                    {
                        self.client
                            .wait_accepted(outbox, crate::bridge::WAIT)
                            .await
                            .map_err(mapped)?;
                        return Ok(false);
                    }
                    if !self.ready(id).await? {
                        return Err(Outcome::CapabilityAbsent.into());
                    }
                    &chosen
                };
                if let Some(said) = event.said_by() {
                    let slot = crate::routing::route_key(&message, event)?;
                    let original = self
                        .store
                        .get::<rtk_types::Timestamp>(key("route-adoption", &slot)?)
                        .await?;
                    if original.is_none_or(|at| said < at) {
                        self.after_adoption(destination, said).await?;
                    }
                }
                if matches!(route, Route::Prompt(_)) {
                    let about = crate::dialogue::statement_about(
                        destination.config().space,
                        &("choose", &message.account, event.event_id()),
                    )?;
                    self.deliver_direct(
                        destination,
                        about,
                        &message.account.user,
                        Some(CHOOSE.into()),
                    )
                    .await?;
                    return Err(Outcome::TargetMismatch.into());
                }
                destination
            }
        };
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
                let id = event.event_id().to_owned();
                let typed = event.message().ok().and_then(|message| {
                    Some((
                        id.clone(),
                        message.operation?,
                        Proposer::Account(message.account),
                    ))
                });
                let replay = known(id).await?.is_some();
                let post = event.post().to_owned();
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
                self.store
                    .put(crate::routing::post_key(config.id, &post)?, true)
                    .await?;
                (outbox, replay, typed)
            }
            #[cfg(feature = "email")]
            Inbound::Mail(mail) => {
                let mut parsed = self.attributed(registration, &mail, now).await?;
                if registration.is_pair().await? {
                    // It answered a mail that only its one user was sent.
                    parsed.from = config.target.clone();
                    if let Some((_, words)) = crate::routing::selector(parsed.text.trim_start()) {
                        parsed.text = words.to_owned();
                    }
                }
                // The mailbox is older than the attachment, and what lay in it was not sent here.
                // The clocks of two mail servers may be some minutes apart.
                if let Some(arrived) = crate::email::arrived(&mail.mime) {
                    let arrived = arrived.saturating_add(rtk_types::DurationMs::from_mins(5));
                    self.after_adoption(registration, arrived).await?;
                }
                let taken = ingest
                    .accept_mail_inner(&self.endpoint, mail, config.space, now, blobs, parsed)
                    .await?;
                let command = taken.command.map(|(signer, account, operation)| {
                    let proposer = match signer {
                        Some(principal) => Proposer::Member(principal, account),
                        None => Proposer::Claimed(account),
                    };
                    (taken.event_id, operation, proposer)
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

    /// Where a mail belongs. A mailbox server vouches for no sender, so a mail counts as its
    /// address's own once it answers one of the bridge's mails to that address: those carry random
    /// identifiers that only its readers and the providers on the way saw. Such a mail may go on with
    /// a conversation its author started, or ask something of the bridge. A request by any other mail
    /// is answered with how to prove it (PRD §17.6 "Start talking").
    #[cfg(feature = "email")]
    async fn route_mail(
        &self,
        registration: &Registration,
        mail: &crate::transport::MailboxEvent,
    ) -> Result<MailRoute>
    where
        T: crate::outbound::PlatformTransport,
    {
        let parsed = crate::email::ReceivedMail::parse(&mail.mime)?;
        if parsed.bridge_origin || mail.namespace != registration.config().namespace {
            return Ok(MailRoute::Here);
        }
        let from = parsed.claimed_from.to_ascii_lowercase();
        let mut proven = false;
        for id in &parsed.answers {
            let said: Option<String> = self.store.get(crate::store::key("mail-said", id)?).await?;
            proven |= said.as_deref() == Some(from.as_str());
        }
        let mut pairs = Vec::new();
        let mut answered = None;
        for held in self.serving_registrations().await? {
            let config = held.config();
            if config.platform != crate::Platform::Email
                || !held.is_pair().await?
                || !config.target.eq_ignore_ascii_case(&from)
            {
                continue;
            }
            for id in &parsed.answers {
                let root = crate::store::key("mail-root", &(config.id, id))?;
                if self.store.get::<rtk_types::ThreadId>(root).await?.is_some() {
                    answered = Some(config.id);
                }
            }
            pairs.push(held);
        }
        proven |= answered.is_some();
        let words = parsed.text.trim_start();
        let first = words.lines().next().unwrap_or("");
        let asked = parsed
            .operation
            .clone()
            .filter(|operation| crate::start::asks_the_bridge(&operation.name))
            // The subject of an answer is the bridge's own, so the request stands in the mail.
            .or_else(|| {
                proven
                    .then(|| crate::ingest::start_request(first))
                    .flatten()
            });
        if let Some(operation) = asked {
            if parsed.automatic {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(arrived) = crate::email::arrived(&mail.mime) {
                let arrived = arrived.saturating_add(rtk_types::DurationMs::from_mins(5));
                self.after_adoption(registration, arrived).await?;
            }
            let ask = if !proven {
                crate::start::Ask::Unproven
            } else if operation.name == crate::updates::UPDATES {
                crate::start::Ask::Updates(pairs.iter().map(|pair| pair.config().id).collect())
            } else {
                crate::start::Ask::Talk
            };
            let account = crate::identity::Account {
                platform: crate::Platform::Email,
                workspace: mail.namespace.clone(),
                user: from,
            };
            account.validate()?;
            let text = operation.args.get("text").and_then(|text| text.as_str());
            // One mail has one identity, whatever number its mailbox gives it.
            let event = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&mail.mime));
            self.record_start(
                registration,
                &event,
                account,
                text.unwrap_or("").to_owned(),
                ask,
            )
            .await?;
            return Ok(MailRoute::Taken);
        }
        if !proven || pairs.is_empty() {
            return Ok(MailRoute::Here);
        }
        // Which conversation: the one whose mail it answers, the one it names, or the only one.
        let mut named = None;
        if let Some((name, _)) = crate::routing::selector(first) {
            for pair in &pairs {
                if self.is_named(pair, name).await? {
                    named = Some(pair.config().id);
                }
            }
        }
        let only = (pairs.len() == 1).then(|| pairs[0].config().id);
        let Some(id) = named.or(answered).or(only) else {
            let about = crate::dialogue::statement_about(
                registration.config().space,
                &("choose", rtk_crypto::sha256(&mail.mime)),
            )?;
            self.deliver_direct(registration, about, &from, Some(CHOOSE.into()))
                .await?;
            return Err(Outcome::TargetMismatch.into());
        };
        let pair = self.registration(id).await?;
        self.sync(&pair).await?;
        if !self.ready(id).await? {
            return Err(Outcome::CapabilityAbsent.into());
        }
        Ok(MailRoute::Pair(Box::new(pair)))
    }

    /// An authenticated request to the bridge itself, kept for its serving pass.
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
        let updates = message
            .operation
            .as_ref()
            .is_some_and(|operation| operation.name == crate::updates::UPDATES);
        if updates {
            self.accept_updates(registration, event, message).await?;
            return Ok(true);
        }
        let text = message.command_text();
        self.record_start(
            registration,
            event.event_id(),
            message.account,
            text,
            crate::start::Ask::Talk,
        )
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
            Some(Asked::Kept(ask)) => Some(*ask),
            None => match self.operation_ask(config, operation, proposer).await? {
                Some((ask, typed_by)) => self.keep_ask(config.id, &marker, ask, typed_by).await?,
                None => None,
            },
        };
        if let Some(ask) = ask {
            crate::dialogue::send(&self.endpoint, &self.client, config.space, &ask).await?;
            crate::bridge::boundary("bridge.operation.said")?;
        }
        self.store.put(marker, Asked::Said).await
    }

    /// Keep `ask` under `marker` before it is said, unless as many operations as may wait for the
    /// approvers already do: then it lapses, and is counted.
    async fn keep_ask(
        &self,
        registration: rtk_types::RegistrationId,
        marker: &[u8],
        ask: Dialogue,
        typed_by: TypedBy,
    ) -> Result<Option<Dialogue>> {
        let Dialogue::OperationProposal { proposal, .. } = &ask else {
            return Ok(None);
        };
        let entry = Waiting {
            proposal: proposal.id,
            typed_by: typed_by.clone(),
            until: proposal.expiry,
        };
        let (now, marker) = (self.clock.now(), marker.to_vec());
        let kept = ask.clone();
        let lapsed = self
            .store
            .transaction(move |tx| {
                if typed_by.routed() {
                    let key = waiting_key(registration)?;
                    let mut waiting: Vec<Waiting> =
                        crate::store::get(tx, &key)?.unwrap_or_default();
                    waiting.retain(|held| now < held.until);
                    let own = waiting
                        .iter()
                        .filter(|held| held.typed_by.shares_limit(&typed_by))
                        .count();
                    if waiting.len() >= MAX_WAITING || own >= MAX_WAITING_ONE {
                        let key = crate::store::key("operations-lapsed", &registration)?;
                        let lapsed = crate::store::get::<u64>(tx, &key)?.unwrap_or(0) + 1;
                        crate::store::put(tx, &key, &lapsed)?;
                        return Ok(Some(lapsed));
                    }
                    waiting.push(entry);
                    crate::store::put(tx, &key, &waiting)?;
                }
                crate::store::put(tx, &marker, &Asked::Kept(Box::new(kept)))?;
                Ok(None)
            })
            .await?;
        if let Some(lapsed) = lapsed {
            note!(
                Refused,
                Step::Bridge,
                "a typed operation lapsed: too many wait for the approvers",
                registration,
                lapsed,
                limit = MAX_WAITING,
                limit_one = MAX_WAITING_ONE
            );
            return Ok(None);
        }
        Ok(Some(ask))
    }

    /// A member took `proposal`: it waits no more.
    pub(crate) async fn operation_settled(
        &self,
        registration: rtk_types::RegistrationId,
        proposal: rtk_types::ProposalId,
    ) -> Result<()> {
        self.store
            .transaction(move |tx| {
                let key = waiting_key(registration)?;
                let mut waiting: Vec<Waiting> = crate::store::get(tx, &key)?.unwrap_or_default();
                waiting.retain(|held| held.proposal != proposal);
                crate::store::put(tx, &key, &waiting)
            })
            .await
    }

    /// Whom to ask for `operation`, and what; nothing where nobody may decide it.
    async fn operation_ask(
        &self,
        config: &crate::registration::Config,
        operation: crate::identity::Operation,
        proposer: Proposer,
    ) -> Result<Option<(Dialogue, TypedBy)>> {
        // The approvers the space's policy names, without the bridge and `asker`.
        let approvers_but = async |asker: Option<rtk_types::PrincipalId>| -> Result<_> {
            let excluded = [Some(self.principal().await?), asker];
            self.endpoint
                .approvers(config.space, excluded.into_iter().flatten().collect())
                .await
                .map_err(mapped)
        };
        // Whoever can confirm it for themselves does. An account linked to nobody, or to someone
        // with no device out of their agents' reach, cannot: the approvers the space's policy
        // names are asked instead (PRD §17.6, §6.9), and where it names none the operation lapses.
        let mut approvers = BTreeSet::new();
        let (principal, typed_by) = match proposer {
            Proposer::Member(principal, account) => (Some(principal), TypedBy::Signed(account)),
            Proposer::Claimed(account) => {
                approvers = approvers_but(None).await?;
                (approvers.first().copied(), TypedBy::Claimed(account))
            }
            Proposer::Account(account) => {
                let link = self
                    .identities()
                    .in_space(config.space)
                    .linked(&account)
                    .await?;
                let decides = match &link {
                    Some(link) => self.can_decide(link).await?,
                    None => false,
                };
                match link {
                    Some(link) if decides => (Some(link.principal), TypedBy::Linked(account)),
                    link => {
                        approvers = approvers_but(link.map(|link| link.principal)).await?;
                        (approvers.first().copied(), TypedBy::Unlinked(account))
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
                typed_by.clone(),
                self.clock.now(),
                &mut rtk_crypto::OsRng,
            )
            .await?;
        let ask = Dialogue::OperationProposal {
            registration: config.id,
            proposal,
            approvers,
        };
        Ok(Some((ask, typed_by)))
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

    /// A source position can cover several rooms. Transfer custody of blocked
    /// events to the private store before acknowledging the page. Deduplicate
    /// the transfer itself across crashes between the two commits.
    async fn park(&self, prefix: Vec<u8>, space: SpaceId, event: VerifiedEvent) -> Result<()> {
        // A conflicting replay must not block the rest of the source page.
        if let Err(error) = event.received_at(&self.store, self.clock.now()).await {
            if error.0 != Outcome::TargetMismatch {
                return Err(error);
            }
            note!(
                Refused,
                Step::Bridge,
                "parked event identifier reused with different content",
                space,
                outcome = error.0
            );
            return Ok(());
        }
        let index = key("parked", &(&prefix, event.event_id()))?;
        self.store
            .transaction(move |tx| {
                if get::<bool>(tx, &index)?.is_some() {
                    return Ok(());
                }
                let head = key("parking-head", &prefix)?;
                let seq = get::<u64>(tx, &head)?.unwrap_or_default();
                put(tx, &head, &seq.saturating_add(1))?;
                put(tx, &index, &true)?;
                put(
                    tx,
                    &[prefix, seq.to_be_bytes().to_vec()].concat(),
                    &(space, index, StoredEvent::from(event)),
                )
            })
            .await
    }

    /// A blocked download and its conversation wait durably. Other transient
    /// failures leave the source position before the affected event.
    pub async fn inbound_pass<S: InboundSource, F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        source: &S,
        files: &F,
        blobs: &B,
    ) -> Result<InboundReport>
    where
        T: crate::outbound::PlatformTransport,
    {
        self.read_inbound(registration, source, &Downloads::new(files), blobs)
            .await
    }

    pub(crate) async fn read_inbound<S: InboundSource, F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        source: &S,
        files: &Downloads<'_, F>,
        blobs: &B,
    ) -> Result<InboundReport>
    where
        T: crate::outbound::PlatformTransport,
    {
        let mut report = InboundReport::default();
        self.sync(registration).await?;
        drop(registration.admit_ingest(self.clock.now()).await?);
        if !self.ready(registration.config().id).await? {
            return Ok(report);
        }
        let prefix = key("file-wait", &source_of(registration))?;
        let mut blocked = BTreeSet::new();
        // A Matrix cursor belongs to a single device. Drain the retired
        // devices' queues for this space before reading its successor.
        let mut queues = Vec::new();
        if registration.config().matrix_relay() {
            for id in self.attachments().await? {
                let old = self.registration(id).await?;
                if old.config().space == registration.config().space
                    && old.config().matrix_relay()
                    && old.ended(self.clock.now()).await?
                {
                    queues.push(key("file-wait", &source_of(&old))?);
                }
            }
        }
        queues.push(prefix.clone());
        for queue in queues {
            let mut after = None::<Vec<u8>>;
            loop {
                let prefix = queue.clone();
                let page = self
                    .store
                    .transaction(move |tx| {
                        scan_after::<(SpaceId, Vec<u8>, StoredEvent)>(
                            tx,
                            &prefix,
                            after.as_deref(),
                            32,
                        )
                    })
                    .await?;
                let Some((last, _)) = page.last() else { break };
                after = Some(last.clone());
                for (slot, (space, index, event)) in page {
                    if blocked.contains(&space) {
                        continue;
                    }
                    match self
                        .ingest_event(registration, Inbound::Event(event.into()), files, blobs)
                        .await
                    {
                        Ok(_) => report.accepted += 1,
                        Err(error) if transient(&error.0) => {
                            report.deferred = Some(error.0);
                            blocked.insert(space);
                            continue;
                        }
                        Err(error) => report.dropped.push(error.0),
                    }
                    self.store
                        .transaction(move |tx| {
                            delete(tx, &slot)?;
                            delete(tx, &index)
                        })
                        .await?;
                }
            }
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
            // The source waits for something to be said, and the attachment may have ended while it
            // waited.
            self.sync(registration).await?;
            drop(registration.admit_ingest(self.clock.now()).await?);
            let mut acks = Vec::with_capacity(batch.len());
            for (inbound, ack) in batch {
                match inbound {
                    Err(Error(outcome)) => report.dropped.push(outcome),
                    Ok(inbound) => {
                        let candidate = match &inbound {
                            Inbound::Event(event)
                                if !blocked.is_empty()
                                    || event.files().is_ok_and(|f| !f.is_empty()) =>
                            {
                                match event.message() {
                                    Ok(message)
                                        if !message.operation.as_ref().is_some_and(|op| {
                                            crate::start::asks_the_bridge(&op.name)
                                        }) =>
                                    {
                                        match self.route(event, &message, None).await {
                                            Ok(Route::Deliver(id)) => Some((
                                                self.registration(id).await?.config().space,
                                                event.clone(),
                                            )),
                                            Err(error) if transient(&error.0) => return Err(error),
                                            _ => None,
                                        }
                                    }
                                    _ => None,
                                }
                            }
                            _ => None,
                        };
                        if let Some((space, event)) = &candidate
                            && blocked.contains(space)
                        {
                            self.park(prefix.clone(), *space, event.clone()).await?;
                            acks.push(ack);
                            continue;
                        }
                        match self.ingest_event(registration, inbound, files, blobs).await {
                            Ok(_) => report.accepted += 1,
                            Err(error) if transient(&error.0) => {
                                report.deferred = Some(error.0);
                                if let Some((space, event)) = candidate {
                                    self.park(prefix.clone(), space, event).await?;
                                    blocked.insert(space);
                                    acks.push(ack);
                                    continue;
                                }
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
