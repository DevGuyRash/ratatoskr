//! The outbound pass of a mirror bridge (PRD §17.6 "Bridges and the rest of the design",
//! outbound gates G1–G6, §12.9 per-author opt-in, §7.11 secrets, §8 burn, §10.6 E3, §7.10).
//!
//! Each message sequenced in the bridged thread is decided again, in order, at the moment it
//! would cross: an author with no fresh projection naming this attachment, a secret, a
//! view-limited message and a burned message never reach the platform as content. A secret
//! becomes the fixed placeholder and a locator; a withheld message becomes "a message you
//! cannot see here". Every post is a journaled E3 effect whose disclosure intent is durable
//! before the first byte, and a burn requests deletion with the platform's own post ID.
use crate::bridge::{Bridge, read_error, transient};
use crate::error::mapped;
use crate::notice::Locator;
use crate::outbound::{
    BoundaryChecks, Content, CopyFiles, CopyState, Delivery, File, MessageOrigin, MirrorInput,
    PlatformTransport,
};
use crate::registration::{Mode, Registration};
use crate::store::{key, put, scan_after};
use crate::trace::Gate;
use crate::{Error, Result};
use rtk_delivery::{BridgeAuthorization, OutboundKind};
use rtk_env::log::{Step, note};
use rtk_policy::BridgeConsent;
use rtk_sdk::{BrokerClient, EffectOutcome, EffectRunner, Endpoint, MessageFacts};
use rtk_types::{
    HasOutcome, Kind, MessageRef, Outcome, PrincipalId, RegistrationId, RequestId, Seq, ThreadId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Most message rows one pass reads; the cursor resumes where it stopped.
const SCAN_LIMIT: usize = 64;
/// The largest attachment mirrored (PRD §17.6 platform limits).
const MAX_FILE: u64 = 512 * 1024;

fn refusal(body: &[u8]) -> Outcome {
    std::str::from_utf8(body)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(Outcome::Failed)
}

/// What a pass did for one attachment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MirrorReport {
    /// Messages posted as content.
    pub posted: usize,
    /// Messages posted as a placeholder with a locator: a secret, a view-limited message, or
    /// an author who has not opted in, or content that did not fit the platform.
    pub withheld: usize,
    /// Deletion requests made for burned posts, each with the words the UI shows.
    pub deletions: Vec<(MessageRef, String)>,
    /// Why the pass stopped before the end of the thread, for status surfaces.
    pub deferred: Option<Outcome>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Flight {
    message: MessageRef,
    request: RequestId,
    deletion: bool,
    /// Retain the rendered decision even when the request can no longer be opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    placeholder: Option<bool>,
}
/// A mirrored message that may still burn: one record each, so the watch is as long as the
/// deliveries and is read a page at a time. `request` is the carrier request that holds the
/// bridge's copy of what it posted; it burns with the message (PRD §8).
#[derive(Clone, Serialize, Deserialize)]
struct Posted {
    message: MessageRef,
    request: RequestId,
}

/// Watched posts one pass looks at. A pass is bounded; the cursor carries the rest to the next.
const WATCH_PAGE: usize = 128;

fn notice_prefix(id: RegistrationId) -> Vec<u8> {
    [b"rtk-bridges:mirror-notice:".as_slice(), id.as_bytes()].concat()
}

fn watch_prefix(id: RegistrationId) -> Vec<u8> {
    [b"rtk-bridges:mirror-watch:".as_slice(), id.as_bytes()].concat()
}
fn watch_key(id: RegistrationId, message: MessageRef) -> Vec<u8> {
    [watch_prefix(id), message.seq.0.to_be_bytes().to_vec()].concat()
}

/// Mirror gates re-evaluated at every attempt, including retries (PRD §17.6 G3–G4): the
/// author's fresh consent projection and the message's burn state for content; current
/// authority and the attachment's journaled state for new deliveries. A burn never prevents its
/// own deletion request, and a notice has no business at a mirror boundary.
pub struct MirrorBoundary {
    pub endpoint: Endpoint,
    pub client: Arc<BrokerClient>,
    /// Whether the delivery carries the author's content. A placeholder names only the fact
    /// of a message and a locator, so it needs no author consent.
    pub content: bool,
    /// Whether the delivery is the bridge's own statement to a platform user. It carries no
    /// author's words, and what it is "about" may be a stand-in for something never sealed.
    pub statement: bool,
}
impl BoundaryChecks for MirrorBoundary {
    async fn check(
        &self,
        registration: &Registration,
        message: MessageRef,
        kind: OutboundKind,
    ) -> Result<()> {
        Gate::Boundary {
            kind,
            notice: false,
        }
        .check(&registration.store, self.endpoint.now())?;
        let config = registration.config();
        self.endpoint
            .require_fresh_authority_in(config.space)
            .await
            .map_err(read_error)?;
        if self
            .endpoint
            .pair_service(config.space)
            .await
            .map_err(read_error)?
            .is_some()
        {
            self.client.refresh_authority().await.map_err(read_error)?;
        }
        if kind == OutboundKind::BurnDeletion {
            let same_space = message.space == config.space;
            let burned = same_space
                && (matches!(
                    self.endpoint.message_facts(message).await,
                    Err(rtk_sdk::SdkError::Outcome(Outcome::TargetBurned))
                ) || self
                    .client
                    .mirrored_source_burned(message)
                    .await
                    .map_err(read_error)?);
            return Gate::Delete { same_space, burned }
                .check(&registration.store, self.endpoint.now());
        }
        Gate::Standing {
            stands: crate::bridge::stands(&self.endpoint, &self.client, registration).await?,
        }
        .check(&registration.store, self.endpoint.now())?;
        crate::attach::require_mode(&self.endpoint, config.mode.wire()).await?;
        if self.statement {
            return Ok(());
        }
        // A burned message is never posted, not even as a placeholder.
        self.endpoint
            .message_facts(message)
            .await
            .map_err(read_error)?;
        if !self.content {
            return Ok(());
        }
        let message_view = self
            .endpoint
            .bridge_message(message)
            .await
            .map_err(read_error)?;
        let projections = self
            .endpoint
            .consent_projections(config.space, [message_view.facts.author].into())
            .await
            .map_err(read_error)?;
        let freshness = self
            .endpoint
            .security_bounds()
            .await
            .map_err(read_error)?
            .consent_freshness();
        Gate::Consent(BridgeConsent::read(
            &projections,
            message_view.facts.author,
            config.space,
            &message_view.derivative_policy,
            config.platform.name(),
            Some(message_view.facts.thread),
            Some(config.id),
            freshness,
        ))
        .check(&registration.store, self.endpoint.now())
    }
}

/// The unnamed file that stands for an attachment this pass could not carry; the content
/// filter turns it into the "open it in a native client" marker with a locator.
fn uncarried() -> File {
    File {
        name: String::new(),
        media_type: String::new(),
        bytes: Vec::new(),
    }
}

/// The key relay-sealed mail is encrypted to on one pass.
#[cfg(any(feature = "openpgp", feature = "smime"))]
type RelayKey = crate::email::BoundEncryptionKey;
#[cfg(not(any(feature = "openpgp", feature = "smime")))]
type RelayKey = std::convert::Infallible;

impl<T> Bridge<T> {
    /// Reconstruct the active ranges even for registrations persisted before
    /// mirror-begun. A later announcement owns new traffic only while standing.
    pub(crate) async fn reconcile(
        &self,
        registration: &Registration,
        making_ready: bool,
    ) -> Result<(bool, Vec<(Seq, Seq)>)> {
        use crate::store::{delete, get};
        let (id, space) = (registration.config().id, registration.config().space);
        if registration.is_pair().await? {
            if making_ready {
                self.store.put(key("bridge-ready", &id)?, true).await?;
            }
            return Ok((self.ready(id).await?, Vec::new()));
        }
        let mut active = Vec::new();
        let mut ranges = Vec::new();
        for other in self.attachments().await? {
            if !self.ready(other).await? && (!making_ready || other != id) {
                continue;
            }
            let held = self.registration(other).await?;
            if held.config().space != space {
                continue;
            }
            let recorded = held.get::<Seq>("mirror-begun").await?;
            if let Some(start) = recorded {
                ranges.push((start, other));
            }
            if held.ended(self.clock.now()).await? {
                continue;
            }
            self.sync(&held).await?;
            if held.ended(self.clock.now()).await? {
                continue;
            }
            let start = match recorded {
                Some(seq) => seq,
                None => {
                    self.endpoint
                        .bridge_attachments(space)
                        .await
                        .map_err(read_error)?
                        .into_iter()
                        .find(|row| row.attachment.registration == other)
                        .ok_or(Error(Outcome::PolicyInputStale))?
                        .begun
                }
            };
            if recorded.is_none() {
                ranges.push((start, other));
            }
            active.push((start, other));
        }
        active.sort_by_key(|row| row.0);
        let Some(&(begun, winner)) = active.last() else {
            return Ok((false, Vec::new()));
        };
        self.store
            .transaction(move |tx| {
                let current = key("mirror-current", &space)?;
                let previous: Option<(Seq, RegistrationId)> = get(tx, &current)?;
                let mut covered = Vec::new();
                let mut since: Option<Timestamp> = None;
                for (index, &(start, other)) in active.iter().enumerate() {
                    put(tx, &key("mirror-begun", &other)?, &start)?;
                    let cursor = key("mirror-cursor", &other)?;
                    let position = get::<Seq>(tx, &cursor)?.unwrap_or(start).max(start);
                    put(tx, &cursor, &position)?;
                    if let Some((end, _)) = active.get(index + 1) {
                        put(tx, &key("mirror-until", &other)?, end)?;
                    }
                    if let Some(at) = get::<Timestamp>(tx, &key("adopted-at", &other)?)? {
                        since = Some(since.map_or(at, |old| old.min(at)));
                    }
                }
                // A newer attachment may have passed its own start while this
                // one still owes posts before that start. Skip only the interval
                // actually covered, never the gap between the two cursors.
                for (start, other) in ranges {
                    if other == id {
                        continue;
                    }
                    let mut end = get::<Seq>(tx, &key("mirror-cursor", &other)?)?.unwrap_or(start);
                    if let Some(post) = get::<Option<Flight>>(tx, &key("mirror-flight", &other)?)?
                        .flatten()
                        .filter(|f| !f.deletion)
                    {
                        end = end.max(post.message.seq);
                    }
                    if end > start {
                        covered.push((start, end));
                    }
                }
                if let Some(at) = since {
                    put(tx, &key("adopted-at", &winner)?, &at)?;
                }
                if previous != Some((begun, winner)) {
                    note!(
                        Change,
                        Step::Bridge,
                        "serving attachment changed",
                        from = previous.is_some(),
                        to = true,
                        registration = winner,
                        space
                    );
                }
                delete(tx, &key("mirror-until", &winner)?)?;
                put(tx, &current, &(begun, winner))?;

                if making_ready && active.iter().any(|row| row.1 == id) {
                    put(tx, &key("bridge-ready", &id)?, &true)?;
                }
                Ok((winner == id, covered))
            })
            .await
    }
}

impl<T: PlatformTransport> Bridge<T> {
    /// The key relay-sealed mail goes to on this pass, or `None` in any other mode: the one the
    /// attacher's mail-encryption binding names, read live at a fresh head now (PRD §4.11), in the
    /// certificate the attachment's sealed announcement carried.
    async fn relay_key(&self, registration: &Registration) -> Result<Option<RelayKey>> {
        let config = registration.config();
        if config.matrix_relay() || !matches!(config.mode, Mode::RelaySealed) {
            return Ok(None);
        }
        #[cfg(not(any(feature = "openpgp", feature = "smime")))]
        {
            Err(Outcome::CapabilityAbsent.into())
        }
        #[cfg(any(feature = "openpgp", feature = "smime"))]
        {
            let certificate: String = self
                .store
                .get(key("relay-certificate", &config.id)?)
                .await?
                .ok_or(Error(Outcome::PolicyDenied))?;
            let binding = self
                .endpoint
                .mail_encryption_binding(config.registrant, self.kt.as_ref())
                .await
                .map_err(mapped)?;
            crate::email::BoundEncryptionKey::from_binding(&certificate, &binding, self.clock.now())
                .map(Some)
        }
    }

    /// The mail a delivery becomes, encrypted to `relay` where it is relay-sealed: in the mail thread
    /// of its own thread, whose title is the subject. A delivery to another platform is unchanged.
    #[cfg_attr(not(feature = "email"), allow(clippy::unused_async))]
    async fn sealed(
        &self,
        registration: &Registration,
        row: &MessageFacts,
        delivery: Delivery,
        relay: Option<&RelayKey>,
        now: Timestamp,
    ) -> Result<Delivery> {
        #[cfg(not(feature = "email"))]
        {
            let _ = (registration, row, relay, now);
            Ok(delivery)
        }
        #[cfg(feature = "email")]
        {
            #[cfg(not(any(feature = "openpgp", feature = "smime")))]
            let _ = now;
            let config = registration.config();
            if config.platform != crate::Platform::Email {
                return Ok(delivery);
            }
            let kept = key("mail-thread", &(config.id, row.thread))?;
            let parent: Option<crate::email::MailThread> = self.store.get(kept.clone()).await?;
            let subject = self.mail_subject(registration, row).await?;
            let from = &self.provision.local.namespace;
            let (delivery, thread) = match relay {
                None => {
                    let thread = crate::email::MailThread::following(
                        parent.as_ref(),
                        &mut rtk_crypto::OsRng,
                    );
                    let head = crate::email::MailHead {
                        subject,
                        thread: thread.clone(),
                    };
                    let delivery = delivery.fit_plain_email(from, &config.target, head)?;
                    (delivery, thread)
                }
                #[cfg(not(any(feature = "openpgp", feature = "smime")))]
                Some(key) => match *key {},
                #[cfg(any(feature = "openpgp", feature = "smime"))]
                Some(key) => delivery.protect_email(
                    registration,
                    from,
                    &crate::email::date(now),
                    &subject,
                    key,
                    now,
                    &mut rtk_crypto::OsRng,
                    parent.as_ref(),
                )?,
            };
            // An answer names the first mail of the thread, and comes back into this one.
            let root = key("mail-root", &(config.id, thread.root()))?;
            self.store.put(root, row.thread).await?;
            self.store.put(kept, thread).await?;
            Ok(delivery)
        }
    }

    /// The title of `row`'s thread. Its author's opt-in lets it cross as it does their messages (PRD
    /// §12.9); without one, and in the main thread, which has none, the subject says what the mail is.
    #[cfg(feature = "email")]
    async fn mail_subject(
        &self,
        registration: &Registration,
        row: &MessageFacts,
    ) -> Result<String> {
        let space = registration.config().space;
        let title = self.endpoint.thread_title(space, row.thread).await;
        let title = title.map_err(mapped)?.unwrap_or_default();
        if !title.trim().is_empty()
            && let Ok(source) = self.endpoint.thread_announcement(space, row.thread).await
            && let Ok(facts) = self.endpoint.message_facts(source).await
        {
            let authors = [facts.author].into();
            let opted = self.opted_in(registration, authors, Some(row.thread));
            if !opted.await?.is_empty() {
                return Ok(crate::email::subject(&title));
            }
        }
        Ok(crate::email::MIRROR_SUBJECT.into())
    }

    /// Those of `authors` who opt in to this attachment now, in `thread` or else in the space (PRD
    /// §12.9, §17.6 "each author opts in per platform"). Of a message its own policy counts besides.
    #[cfg_attr(not(any(feature = "email", feature = "voice")), allow(dead_code))]
    pub(crate) async fn opted_in(
        &self,
        registration: &Registration,
        authors: BTreeSet<PrincipalId>,
        thread: Option<ThreadId>,
    ) -> Result<BTreeSet<PrincipalId>> {
        let config = registration.config();
        let projections = self
            .endpoint
            .consent_projections(config.space, authors.clone())
            .await
            .map_err(mapped)?;
        let policy = rtk_proto::DerivativePolicy {
            cross_post: rtk_proto::DerivativeValue::Allow,
            bridge_platforms: [config.platform.name().to_owned()].into(),
            ..Default::default()
        };
        let freshness = self
            .endpoint
            .security_bounds()
            .await
            .map_err(mapped)?
            .consent_freshness();
        let may = |author: &PrincipalId| {
            Gate::Consent(BridgeConsent::read(
                &projections,
                *author,
                config.space,
                &policy,
                config.platform.name(),
                thread,
                Some(config.id),
                freshness,
            ))
            .check(&registration.store, self.endpoint.now())
            .is_ok()
        };
        Ok(authors.into_iter().filter(may).collect())
    }

    /// One outbound pass for one attachment. Errors are for this attachment only.
    pub async fn mirror_pass(&self, registration: &Registration) -> Result<MirrorReport> {
        let mut pass = self.mirror_once(registration).await;
        if let Ok(report) = &mut pass
            && let Err(error) = self.queue_notices(registration).await
        {
            report.deferred.get_or_insert(error.0);
        }
        let stopped = match &pass {
            Ok(report) => report.deferred.as_ref(),
            Err(error) => Some(&error.0),
        };
        let config = registration.config();
        if config.matrix_relay()
            && (stopped.is_none() || stopped == Some(&Outcome::VerificationStale))
        {
            let held = stopped.is_some();
            if registration
                .get::<bool>("matrix-hold")
                .await?
                .unwrap_or(false)
                != held
            {
                crate::dialogue::send(
                    &self.endpoint,
                    &self.client,
                    config.space,
                    &crate::dialogue::Dialogue::MatrixHold {
                        registration: config.id,
                        held,
                    },
                )
                .await?;
                registration.put("matrix-hold", held).await?;
                note!(
                    Change,
                    Step::Bridge,
                    "Matrix room verification hold changed",
                    from = !held,
                    to = held,
                    registration = config.id
                );
            }
        }
        let key = key("mirror-deferred", &registration.config().id)?;
        let previous = self.store.get::<(Timestamp, Outcome)>(key.clone()).await?;
        if previous.as_ref().map(|(_, reason)| reason) != stopped {
            if let Some(reason) = stopped {
                self.store
                    .put(key, (self.clock.now(), reason.clone()))
                    .await?;
            } else {
                self.store.delete(key).await?;
            }
        }
        pass
    }

    /// The burn authorizes withdrawal (§10.6). No platform reads, new posts,
    /// space reads or resubmission of an unfinished post after detachment.
    pub(crate) async fn withdraw_ended(&self, registration: &Registration) -> Result<MirrorReport> {
        let mut report = MirrorReport::default();
        if let Some(flight) = self.recover_finished(registration, &mut report).await? {
            if flight.deletion {
                if !self.resume(registration, flight, &mut report).await? {
                    return Ok(report);
                }
            } else {
                // Its watch already holds the carrier request. A recorded platform
                // ID still permits deletion, but posting can never resume.
                self.set_cursor(registration.config().id, flight.message.seq)
                    .await?;
                self.set_flight(registration.config().id, None).await?;
            }
        }
        self.delete_burned(registration, &mut report, true).await?;
        Ok(report)
    }

    async fn mirror_once(&self, registration: &Registration) -> Result<MirrorReport> {
        self.sync(registration).await?;
        drop(registration.admit(self.clock.now()).await?);
        let mut report = MirrorReport::default();
        let id = registration.config().id;
        if !self.ready(id).await? {
            return Ok(report);
        }
        let (_, covered) = self.reconcile(registration, false).await?;
        let pending = match self.recover_finished(registration, &mut report).await {
            Err(Error(Outcome::DurablyQueued)) => {
                report.deferred = Some(Outcome::DurablyQueued);
                return Ok(report);
            }
            result => result?,
        };
        // Relay-sealed mail is encrypted to the key the attacher's live mail-encryption binding
        // names (PRD §17.6, §4.11), read again on every pass: a revoked, expired or stale binding
        // stops it with its typed outcome, and nothing is posted or skipped meanwhile.
        let relay = match self.relay_key(registration).await {
            Ok(relay) => relay,
            Err(error) => {
                report.deferred = Some(error.0);
                return Ok(report);
            }
        };
        if pending.is_some()
            && let Err(error) = self.still_private(registration).await
        {
            report.deferred = Some(error.0);
            return Ok(report);
        }
        if let Some(flight) = pending {
            match self.resume(registration, flight, &mut report).await {
                Ok(true) => {}
                Ok(false) => {
                    if matches!(report.deferred, Some(Outcome::OutcomeUnknown { .. }))
                        && !flight.deletion
                        && self.burned(flight.message).await
                    {
                        self.tell_copy(registration, flight.message, CopyState::Unconfirmed)
                            .await?;
                    }
                    return Ok(report);
                }
                Err(error) => {
                    report.deferred = Some(error.0);
                    return Ok(report);
                }
            }
        }
        // The burn feed is applied before anything is decided about a post: a burned message
        // is never posted, and its earlier post is withdrawn.
        let session = self.client_for(registration.config().space).await?;
        if let Err(error) = session.synchronize_burns().await {
            report.deferred = Some(error.outcome());
            return Ok(report);
        }
        if let Err(error) = self.delete_burned(registration, &mut report, false).await {
            report.deferred = Some(error.0);
            return Ok(report);
        }
        let space = registration.config().space;
        let info = self.endpoint.space_info(space).await.map_err(mapped)?;
        let me = self
            .endpoint
            .identity()
            .await
            .map_err(mapped)?
            .certificate
            .statement
            .principal;
        let cursor = self.cursor(id).await?;
        let until: Option<Seq> = self.store.get(key("mirror-until", &id)?).await?;
        if until.is_some_and(|end| cursor >= end) {
            return Ok(report);
        }
        let mut rows = self
            .endpoint
            .deliverable_after(space, cursor, SCAN_LIMIT)
            .await
            .map_err(mapped)?;
        if let Some(end) = until {
            rows.retain(|row| row.message.seq <= end);
        }
        // What waits here is posted once the repository is private again.
        if rows.iter().any(|row| self.bridged(row, me))
            && let Err(error) = self.still_private(registration).await
        {
            report.deferred = Some(error.0);
            return Ok(report);
        }
        for row in rows {
            if covered
                .iter()
                .any(|(start, end)| row.message.seq > *start && row.message.seq <= *end)
            {
                self.set_cursor(id, row.message.seq).await?;
                continue;
            }
            let thread = if row.thread == info.main_thread {
                None
            } else {
                crate::threads::native(&self.store, id, row.thread).await?
            };
            // A mailbox has threads of its own for every thread of the space.
            let carried = row.thread == info.main_thread
                || thread.is_some()
                || registration.config().platform == crate::Platform::Email;
            if !carried || !self.bridged(&row, me) {
                self.set_cursor(id, row.message.seq).await?;
                continue;
            }
            if let Err(error) = self
                .deliver(registration, &row, thread, relay.as_ref(), &mut report)
                .await
            {
                // A transient fault, or an effect left unresolved, stops the pass here so
                // order is kept; a definite refusal of this message alone moves past it.
                report.deferred = Some(error.0.clone());
                if transient(&error.0) || self.flight(id).await?.is_some() {
                    note!(
                        Warn,
                        Step::Bridge,
                        "mirror scan waits at this message",
                        registration = id,
                        outcome = error.0
                    );
                    break;
                }
                self.set_cursor(id, row.message.seq).await?;
            }
        }
        Ok(report)
    }

    /// GitHub mirrors only into private repositories (PRD §25 E3). The operator attested it when
    /// they set the bridge up, and anybody who runs the repository can change it since.
    async fn still_private(&self, registration: &Registration) -> Result<()> {
        let config = registration.config();
        if config.platform != crate::Platform::Github {
            return Ok(());
        }
        let credential = config.credential.ok_or(Error(Outcome::PolicyDenied))?;
        if self.transport.private(credential).await? {
            return Ok(());
        }
        note!(
            Refused,
            Step::Bridge,
            "nothing is posted to a repository that is public",
            registration = config.id
        );
        Err(Outcome::PolicyDenied.into())
    }

    /// Only content from other members crosses: never what this bridge
    /// sealed itself (the loop guard on the space side, PRD §11.5), and never protocol rows.
    pub(crate) fn bridged(&self, row: &MessageFacts, me: PrincipalId) -> bool {
        !row.commit
            && row.author != me
            && matches!(
                row.kind,
                Kind::Text | Kind::Secret | Kind::ApprovalRequest | Kind::Request | Kind::External
            )
    }

    async fn deliver(
        &self,
        registration: &Registration,
        row: &MessageFacts,
        thread: Option<String>,
        relay: Option<&RelayKey>,
        report: &mut MirrorReport,
    ) -> Result<()> {
        let config = registration.config();
        let Some(delivery) = self.plan(registration, row).await? else {
            return self.set_cursor(config.id, row.message.seq).await;
        };
        if config.platform == crate::Platform::Discord
            && let Some(channel) = &thread
        {
            // A burn has to find the post there.
            self.store
                .put(
                    crate::outbound::posted_in(config.id, row.message)?,
                    channel.clone(),
                )
                .await?;
        }
        let delivery = delivery.in_thread(thread);
        let now = self.clock.now();
        let delivery = self.sealed(registration, row, delivery, relay, now).await?;
        // One message of the approval's reach, however often this one is retried.
        registration.spend(row.message).await?;
        let delivery = self.host_media(registration, row.message, delivery).await?;
        let request = fresh_request();
        let flight = Flight {
            message: row.message,
            request,
            deletion: false,
            placeholder: Some(!delivery.carries_content()),
        };
        self.set_flight(config.id, Some(flight)).await?;
        // Watched from before its request exists: whether or not it is ever posted, the copy
        // in the carrier burns when the message does.
        self.watch(config.id, row.message, request).await?;
        let executor = self.principal().await?;
        delivery
            .submit(
                &self.endpoint,
                &self.client,
                self.carrier,
                executor,
                config.platform,
                request,
                now,
            )
            .await?;
        if delivery.carries_content() {
            // Kept from before the first upload: a burn has to say what no answer named.
            let sent = (now, delivery.files().len() as u64);
            self.store
                .put(attempt_key(config.id, row.message)?, sent)
                .await?;
        }
        let outcome = self.run(registration, &delivery, request).await;
        self.settle(
            registration,
            flight,
            outcome,
            report,
            !delivery.carries_content(),
        )
        .await
    }

    /// Decide what, if anything, this row becomes: `None` when it is not bridged at all
    /// (a direct space, another bridge's data, an undeclared operator), otherwise the
    /// delivery before mail protection and media hosting.
    async fn plan(
        &self,
        registration: &Registration,
        row: &MessageFacts,
    ) -> Result<Option<Delivery>> {
        let config = registration.config();
        let secret = row.kind == Kind::Secret;
        let locator = match self
            .endpoint
            .create_locator(row.message)
            .await
            .map_err(read_error)
        {
            Ok(text) => Locator::parse(text).map_err(crate::error::mapped)?,
            // Burned or hidden before it could be reported: nothing crosses.
            Err(error) if transient(&error.0) => return Err(error),
            Err(_) => return Ok(None),
        };
        let (content, policy) = if secret || row.view_limited {
            // No envelope, handle, kind, name or policy is read; only the fact of a message.
            (Content::LocatorOnly, rtk_proto::DerivativePolicy::default())
        } else {
            match self
                .endpoint
                .bridge_message(row.message)
                .await
                .map_err(read_error)
            {
                Ok(view) => {
                    let mut content = Content::from_payload(&view.payload);
                    if let Content::Text { files, .. } = &mut content {
                        for (index, info) in &view.attachments {
                            files.push(self.carry(row.message, *index, info).await?);
                        }
                    }
                    (content, view.derivative_policy)
                }
                Err(error) if transient(&error.0) => return Err(error),
                Err(_) => return Ok(None),
            }
        };
        let info = self
            .endpoint
            .space_info(config.space)
            .await
            .map_err(read_error)?;
        let origin = if row.kind == Kind::External {
            // Data another bridge sealed is bridge-asserted: it goes back only to its own
            // platform, never through this attachment (PRD §17.6).
            MessageOrigin::BridgeAsserted {
                registration: RegistrationId::from_bytes([0; 16]),
            }
        } else {
            MessageOrigin::Native
        };
        let authorization = BridgeAuthorization {
            attachment: Ok(()),
            // The space's standing-scope approval: held, in force, with reach left (PRD §6.9).
            approval: match registration.standing(row.message).await {
                Err(outcome) if transient(&outcome) || outcome == Outcome::Failed => {
                    return Err(Outcome::TargetUnavailable.into());
                }
                decision => decision,
            },
            // The bridge's own plaintext-inventory declaration names who operates it; an
            // unnamed operator is the host (PRD §17.6), declared as such.
            operator_declared: matches!(
                &config.placement,
                rtk_labels::inventory::Placement::Service { .. }
            ),
            // A direct or note-to-self space has no bridge; a bridged pair space is one.
            direct_space: matches!(
                info.kind,
                rtk_sdk::SpaceKind::Direct { .. } | rtk_sdk::SpaceKind::Solo
            ),
            secret,
            per_principal_burn: row.view_limited,
            consent: Ok(()),
            burn: self
                .endpoint
                .message_facts(row.message)
                .await
                .map(|_| ())
                .map_err(read_error)
                .map_err(|e| e.0),
            authority: self
                .endpoint
                .require_fresh_authority_in(config.space)
                .await
                .map_err(read_error)
                .map_err(|e| e.0),
            network: Ok(()),
            relay_header_protection: matches!(config.mode, Mode::RelaySealed)
                && crate::registration::relay_sealed_built(config.platform),
        };
        // An opt-in counts for an hour and is renewed in the log. One that ran out while the bridge
        // was away may be renewed in what it has not read yet, and a placeholder would be for good.
        let read = self.endpoint.has_read_lately(config.space);
        let read = read.await.map_err(read_error)?;
        let projections = self
            .endpoint
            .consent_projections(config.space, [row.author].into())
            .await
            .map_err(read_error)?;
        let freshness = self
            .endpoint
            .security_bounds()
            .await
            .map_err(read_error)?
            .consent_freshness();
        let counts = projections.fresh(row.author, config.space, self.clock.now(), freshness);
        let ran_out =
            counts.is_none() && projections.highest_cg(row.author, config.space).is_some();
        if ran_out && !read && !secret && !row.view_limited {
            return Err(Outcome::PolicyInputStale.into());
        }
        for result in [&authorization.burn, &authorization.authority] {
            if let Err(outcome) = result
                && transient(outcome)
            {
                return Err(Error(outcome.clone()));
            }
        }
        match Delivery::mirror(
            registration,
            MirrorInput {
                message: row.message,
                thread: row.thread,
                author: row.author,
                policy,
                per_principal_burn: row.view_limited,
                origin,
                content,
                locator,
            },
            authorization,
            &projections,
            // Read after the opt-in: one that arrived during this pass is dated after its start,
            // and would count as none.
            self.clock.now(),
            freshness,
        ) {
            Ok(delivery) => Ok(Some(delivery.carried_in(self.carrier))),
            // "Not bridged": nothing about it reaches the platform, not even a placeholder.
            Err(Error(Outcome::PolicyDenied | Outcome::CapabilityAbsent)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// One attachment's bytes, or the unnamed marker file when it cannot be carried.
    async fn carry(
        &self,
        message: MessageRef,
        index: u32,
        info: &rtk_sdk::AttachmentInfo,
    ) -> Result<File> {
        // Neither the carrier request nor a hosted copy can enforce an independent
        // file deadline (§7.9, §8.2). Leave the bytes and name at the endpoint.
        if info.expires_at.is_some() || info.erased || info.size > MAX_FILE {
            return Ok(uncarried());
        }
        let session = self.client_for(message.space).await?;
        crate::bridge::boundary("bridge.mirror.file")
            .map_err(|_| Error(Outcome::TargetUnavailable))?;
        match self
            .endpoint
            .read_attachment(message, index as usize, MAX_FILE, &*session)
            .await
            .map_err(read_error)
        {
            Ok(bytes) => Ok(File {
                name: info.name.clone(),
                media_type: info.media_type.clone(),
                bytes: bytes.to_vec(),
            }),
            Err(error) if transient(&error.0) => Err(error),
            Err(_) => Ok(uncarried()),
        }
    }

    pub(crate) async fn run(
        &self,
        registration: &Registration,
        delivery: &Delivery,
        request: RequestId,
    ) -> Result<EffectOutcome> {
        let runner = EffectRunner::new(self.endpoint.clone());
        delivery
            .run(
                registration,
                &runner,
                &self.client,
                request,
                &self.transport,
                &MirrorBoundary {
                    endpoint: self.endpoint.clone(),
                    client: self.client_for(registration.config().space).await?,
                    content: delivery.carries_content(),
                    statement: delivery.is_statement(),
                },
                &self.workers,
                self.clock.clone(),
            )
            .await
    }

    /// The platform has already accepted this post. In one commit retire the
    /// request, advance the scan and leave the author a durable notice (§17.6).
    async fn posted(&self, id: RegistrationId, flight: Flight, placeholder: bool) -> Result<()> {
        let message = flight.message;
        let pending = [notice_prefix(id), message.seq.0.to_be_bytes().to_vec()].concat();
        self.store
            .transaction(move |tx| {
                put(tx, &key("mirror-flight", &id)?, &None::<Flight>)?;
                crate::bridge::boundary("bridge.mirror.retiring_flight")?;
                put(tx, &key("mirror-cursor", &id)?, &message.seq)?;
                put(tx, &pending, &(flight.request, message, placeholder))
            })
            .await
    }

    /// The endpoint outbox is a different store. Reuse the original request ID
    /// in the source space so interruption after enqueue cannot repeat a notice.
    async fn queue_notices(&self, registration: &Registration) -> Result<()> {
        let id = registration.config().id;
        let pending = self
            .store
            .transaction(move |tx| {
                // One resumed flight plus this pass's new deliveries.
                scan_after::<(RequestId, MessageRef, bool)>(
                    tx,
                    &notice_prefix(id),
                    None,
                    SCAN_LIMIT + 1,
                )
            })
            .await?;
        for (key, (request, message, placeholder)) in pending {
            crate::bridge::boundary("bridge.mirror.before_notice")?;
            let notice = crate::dialogue::Dialogue::Mirrored {
                registration: id,
                message,
                placeholder,
            };
            crate::dialogue::queue(&self.endpoint, message.space, &notice, Some(request)).await?;
            crate::bridge::boundary("bridge.mirror.after_notice")?;
            self.store.delete(key).await?;
        }
        Ok(())
    }

    async fn accepted(
        &self,
        registration: &Registration,
        flight: Flight,
        report: &mut MirrorReport,
        placeholder: bool,
    ) -> Result<()> {
        let id = registration.config().id;
        let message = flight.message;
        if flight.deletion {
            let told = self
                .tell_copy(registration, message, CopyState::Requested)
                .await?;
            self.retire(id, message).await?;
            self.set_flight(id, None).await?;
            report.deletions.extend(told.map(|told| (message, told)));
        } else {
            self.posted(id, flight, placeholder).await?;
            if placeholder {
                report.withheld += 1;
            } else {
                report.posted += 1;
            }
        }
        Ok(())
    }
    /// Erase the carrier copy before a new plan replaces its burn watch.
    async fn erase_unsent(&self, id: RegistrationId, flight: &Flight) -> Result<()> {
        self.burn_carried(&Posted {
            message: flight.message,
            request: flight.request,
        })
        .await?;
        crate::bridge::boundary("bridge.mirror.erased_unsent")?;
        self.store.delete(attempt_key(id, flight.message)?).await
    }

    async fn settle(
        &self,
        registration: &Registration,
        flight: Flight,
        outcome: Result<EffectOutcome>,
        report: &mut MirrorReport,
        placeholder: bool,
    ) -> Result<()> {
        let id = registration.config().id;
        let message = flight.message;
        match outcome {
            Ok(
                EffectOutcome::Done { .. }
                | EffectOutcome::DoneWithoutAnswer { .. }
                | EffectOutcome::Recovered { .. },
            ) => {
                self.accepted(registration, flight, report, placeholder)
                    .await
            }
            Ok(EffectOutcome::FailedDefinite { response, .. }) => {
                let outcome = refusal(&response.body);
                if !flight.deletion {
                    if transient(&outcome) {
                        self.erase_unsent(id, &flight).await?;
                    } else {
                        self.not_posted(id, message).await?;
                    }
                }
                self.set_flight(id, None).await?;
                Err(Error(outcome))
            }
            Ok(EffectOutcome::Abandoned) => {
                if !flight.deletion {
                    self.set_cursor(id, message.seq).await?;
                }
                self.set_flight(id, None).await?;
                Ok(())
            }
            Ok(EffectOutcome::OutcomeUnknown { reason }) => {
                Err(Error(Outcome::OutcomeUnknown { reason }))
            }
            Err(error) => Err(error),
        }
    }

    /// Account for completed work or release a proven unsent, expired plan.
    /// Fresh plans go through today's relay key, burn feed and author consent.
    async fn recover_finished(
        &self,
        registration: &Registration,
        report: &mut MirrorReport,
    ) -> Result<Option<Flight>> {
        let id = registration.config().id;
        let Some(flight) = self.flight(id).await? else {
            return Ok(None);
        };
        let runner = EffectRunner::new(self.endpoint.clone());
        let Some(standing) = Delivery::settled(
            registration,
            &runner,
            &self.client,
            self.carrier,
            flight.request,
            flight.message,
            if flight.deletion {
                crate::outbound::Part::Deletion
            } else {
                crate::outbound::Part::Copy
            },
        )
        .await?
        else {
            return Ok(Some(flight));
        };
        let retry = standing == rtk_sdk::EffectStanding::Ended
            && !flight.deletion
            && runner
                .last_response(self.carrier, flight.request)
                .await
                .map_err(read_error)?
                .is_some_and(|response| transient(&refusal(&response.body)));
        if standing == rtk_sdk::EffectStanding::NotDone || retry {
            if !flight.deletion {
                self.erase_unsent(id, &flight).await?;
            }
            self.set_flight(id, None).await?;
            return Ok(None);
        }
        if standing == rtk_sdk::EffectStanding::Done {
            let placeholder = match flight.placeholder {
                Some(value) => value,
                None if flight.deletion => false,
                // Older flights kept this fact only in the carrier. Read our
                // own history under the burn gate, never execute from it.
                None => {
                    let reference = self
                        .endpoint
                        .request_message(self.carrier, flight.request)
                        .await
                        .map_err(mapped)?;
                    let held = self
                        .endpoint
                        .bridge_message(reference)
                        .await
                        .map_err(mapped)?;
                    let rtk_proto::Payload::Request(request) = held.payload else {
                        return Err(Outcome::TargetMismatch.into());
                    };
                    !Delivery::decode_plan(registration, self.carrier, &request.args)?
                        .carries_content()
                }
            };
            self.accepted(registration, flight, report, placeholder)
                .await?;
        } else {
            if flight.deletion {
                self.refused(registration, flight.message).await?;
            } else {
                self.set_cursor(id, flight.message.seq).await?;
            }
            self.set_flight(id, None).await?;
            report.deferred = Some(Outcome::Failed);
        }
        Ok(None)
    }

    /// Resume the one delivery in flight: the SDK's attempt log says where it stopped.
    /// `Ok(true)` means it finished and the pass continues.
    async fn resume(
        &self,
        registration: &Registration,
        flight: Flight,
        report: &mut MirrorReport,
    ) -> Result<bool> {
        let runner = EffectRunner::new(self.endpoint.clone());
        let delivery =
            Delivery::restore_in(registration, &runner, self.carrier, flight.request).await?;
        let mut outcome = self.run(registration, &delivery, flight.request).await;
        if matches!(&outcome, Err(Error(Outcome::Fenced))) {
            runner
                .claim(
                    &self.client,
                    self.carrier,
                    flight.request,
                    rtk_types::Generation(1),
                )
                .await
                .map_err(mapped)?;
            outcome = self.run(registration, &delivery, flight.request).await;
        }
        match self
            .settle(
                registration,
                flight,
                outcome,
                report,
                !delivery.carries_content(),
            )
            .await
        {
            Ok(()) => Ok(true),
            Err(error)
                if !transient(&error.0)
                    && !matches!(error.0, Outcome::OutcomeUnknown { .. })
                    && self.flight(registration.config().id).await?.is_none() =>
            {
                // A definite refusal of this one delivery: past it. A deletion is of a message the
                // cursor passed long ago, so only its watch ends.
                if flight.deletion {
                    self.refused(registration, flight.message).await?;
                    return Ok(true);
                }
                self.set_cursor(registration.config().id, flight.message.seq)
                    .await?;
                report.deferred = Some(error.0);
                Ok(true)
            }
            Err(error) => {
                if flight.deletion && self.flight(registration.config().id).await?.is_some() {
                    self.tell_copy(registration, flight.message, CopyState::Trying)
                        .await?;
                }
                report.deferred = Some(error.0);
                Ok(false)
            }
        }
    }

    /// The platform will not delete this post: its people are told, and it is not asked again.
    async fn refused(&self, registration: &Registration, message: MessageRef) -> Result<()> {
        self.tell_copy(registration, message, CopyState::Refused)
            .await?;
        self.retire(registration.config().id, message).await
    }

    /// Tell the space what became of the copy of a burned message, once for each change. Returns
    /// the words its members read, or nothing where no copy is known.
    async fn tell_copy(
        &self,
        registration: &Registration,
        message: MessageRef,
        state: CopyState,
    ) -> Result<Option<String>> {
        let config = registration.config();
        let store = &registration.store;
        let (state, posted_at, files) = match store.post_for(config.id, message).await? {
            Some((_, at)) => (state, at, store.post_files(config.id, message).await?),
            None => match store
                .get::<(Timestamp, u64)>(attempt_key(config.id, message)?)
                .await?
            {
                Some((at, files)) => (CopyState::Unconfirmed, at, Some(files)),
                None => return Ok(None),
            },
        };
        let files = CopyFiles::of(config.platform, files);
        let said = key("copy-told", &(config.id, message))?;
        if registration.is_live(self.clock.now()).await
            && store.get::<CopyState>(said.clone()).await? != Some(state)
        {
            let dialogue = crate::dialogue::Dialogue::CopyBurned {
                registration: config.id,
                message,
                posted_at,
                state,
                files,
            };
            crate::dialogue::send(&self.endpoint, &self.client, config.space, &dialogue).await?;
            crate::bridge::boundary("bridge.copy.announced")?;
            store.put(said, state).await?;
        }
        Ok(Some(Delivery::deletion_notice(
            config.platform,
            posted_at,
            state,
            files,
        )))
    }

    /// Request deletion of each post whose message has since burned, using the platform's own
    /// post ID (PRD §17.6 Burn). Advisory: the burn stands whatever the platform does.
    async fn delete_burned(
        &self,
        registration: &Registration,
        report: &mut MirrorReport,
        ended: bool,
    ) -> Result<()> {
        let id = registration.config().id;
        let now = self.clock.now();
        for posted in self.watched(id).await? {
            let burned = if ended {
                self.client
                    .mirrored_source_burned(posted.message)
                    .await
                    .map_err(mapped)?
            } else {
                self.burned(posted.message).await
            };
            if !burned {
                continue;
            }
            self.burn_carried(&posted).await?;
            if !registration.config().platform.deletes_posts() {
                self.tell_copy(registration, posted.message, CopyState::Kept)
                    .await?;
                self.retire(id, posted.message).await?;
                continue;
            }
            let delivery = match Delivery::burn_delete(registration, posted.message, now).await {
                Ok(delivery) => delivery.carried_in(self.carrier),
                // Posted as a placeholder, or no answer names it: nothing to delete.
                Err(Error(Outcome::NotFound)) => {
                    self.tell_copy(registration, posted.message, CopyState::Unconfirmed)
                        .await?;
                    self.retire(id, posted.message).await?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let request = fresh_request();
            let flight = Flight {
                message: posted.message,
                request,
                deletion: true,
                placeholder: None,
            };
            self.set_flight(id, Some(flight)).await?;
            let executor = self.principal().await?;
            delivery
                .submit(
                    &self.endpoint,
                    &self.client,
                    self.carrier,
                    executor,
                    registration.config().platform,
                    request,
                    now,
                )
                .await?;
            let outcome = self.run(registration, &delivery, request).await;
            match self
                .settle(registration, flight, outcome, report, false)
                .await
            {
                Ok(()) => {}
                // The request was made and the platform refused it for good. Deletion is advisory:
                // the obligation is met, and a refused one never holds up the thread. A fault on
                // this side leaves the post watched, and the next pass asks again.
                Err(error) if self.flight(id).await?.is_none() => {
                    if transient(&error.0) {
                        return Err(error);
                    }
                    self.refused(registration, posted.message).await?;
                }
                Err(error) => {
                    self.tell_copy(registration, posted.message, CopyState::Trying)
                        .await?;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    async fn burned(&self, message: MessageRef) -> bool {
        matches!(
            self.endpoint.message_facts(message).await,
            Err(rtk_sdk::SdkError::Outcome(Outcome::TargetBurned))
        )
    }
    /// The platform refused this post. Files are uploaded before it, so one of them may be there.
    async fn not_posted(&self, id: RegistrationId, message: MessageRef) -> Result<()> {
        let attempt = attempt_key(id, message)?;
        match self.store.get::<(Timestamp, u64)>(attempt.clone()).await? {
            Some((_, 0)) => self.store.delete(attempt).await,
            _ => Ok(()),
        }
    }

    async fn cursor(&self, id: RegistrationId) -> Result<Seq> {
        Ok(self
            .store
            .get(key("mirror-cursor", &id)?)
            .await?
            .unwrap_or(Seq(0)))
    }
    async fn set_cursor(&self, id: RegistrationId, seq: Seq) -> Result<()> {
        self.store.put(key("mirror-cursor", &id)?, seq).await
    }
    async fn flight(&self, id: RegistrationId) -> Result<Option<Flight>> {
        Ok(self
            .store
            .get::<Option<Flight>>(key("mirror-flight", &id)?)
            .await?
            .flatten())
    }
    async fn set_flight(&self, id: RegistrationId, flight: Option<Flight>) -> Result<()> {
        self.store.put(key("mirror-flight", &id)?, flight).await
    }
    /// The next page of the burn watch: the posts after the cursor, wrapping to the start when
    /// the end is reached, so every live post is looked at in turn however many there are.
    async fn watched(&self, id: RegistrationId) -> Result<Vec<Posted>> {
        let cursor_key = key("mirror-watch-cursor", &id)?;
        let from = self
            .store
            .get::<Option<Vec<u8>>>(cursor_key.clone())
            .await?
            .flatten();
        let prefix = watch_prefix(id);
        let started_at_start = from.is_none();
        let (page, next) = self
            .store
            .transaction(move |tx| {
                let mut page = scan_after::<Posted>(tx, &prefix, from.as_deref(), WATCH_PAGE)?;
                let mut next = page.last().map(|(key, _)| key.clone());
                if page.len() < WATCH_PAGE {
                    // The end: the rest of this pass starts again from the first post.
                    next = None;
                    if !started_at_start {
                        let rest = WATCH_PAGE - page.len();
                        let wrapped = scan_after::<Posted>(tx, &prefix, None, rest)?;
                        if wrapped.len() == rest {
                            next = wrapped.last().map(|(key, _)| key.clone());
                        }
                        page.extend(wrapped);
                    }
                }
                Ok((page, next))
            })
            .await?;
        self.store.put(cursor_key, next).await?;
        Ok(page.into_iter().map(|(_, posted)| posted).collect())
    }
    async fn watch(
        &self,
        id: RegistrationId,
        message: MessageRef,
        request: RequestId,
    ) -> Result<()> {
        self.store
            .put(watch_key(id, message), Posted { message, request })
            .await
    }
    /// Burn the carrier request holding this bridge's copy of a burned message (PRD §8). A
    /// request that was never authored, or is already burned, leaves nothing to burn.
    async fn burn_carried(&self, posted: &Posted) -> Result<()> {
        let copy = match self
            .endpoint
            .request_message(self.carrier, posted.request)
            .await
        {
            Ok(copy) => copy,
            Err(rtk_sdk::SdkError::Outcome(Outcome::NotFound)) => return Ok(()),
            Err(error) => return Err(mapped(error)),
        };
        if matches!(
            self.endpoint.message_facts(copy).await,
            Err(rtk_sdk::SdkError::Outcome(
                Outcome::TargetBurned | Outcome::NotVisible
            ))
        ) {
            return Ok(());
        }
        // The carrier holds only this bridge's own devices: erasing its copy here, with the
        // epoch update a sender's burn forces, removes the words everywhere they could be read.
        self.endpoint.burn_local(copy).await.map_err(mapped)
    }
    /// The deletion obligation of this post is met: it leaves the burn watch.
    async fn retire(&self, id: RegistrationId, message: MessageRef) -> Result<()> {
        self.store.delete(attempt_key(id, message)?).await?;
        self.store
            .delete(crate::outbound::posted_in(id, message)?)
            .await?;
        let key = watch_key(id, message);
        self.store
            .transaction(move |tx| {
                tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [key])
                    .map_err(|_| Error(Outcome::Failed))?;
                Ok(())
            })
            .await
    }
}

/// When a post was sent and with how many files, while its message can still burn.
fn attempt_key(id: RegistrationId, message: MessageRef) -> Result<Vec<u8>> {
    key("mirror-attempt", &(id, message))
}

pub(crate) fn fresh_request() -> RequestId {
    let mut bytes = [0u8; 16];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut bytes);
    RequestId::from_bytes(bytes)
}

impl crate::store::BridgeStore {
    /// Local mirror deferrals still outstanding, with the first observation of this reason.
    pub async fn mirror_waits(&self) -> Result<Vec<(RegistrationId, Timestamp, Outcome)>> {
        let mut waits = Vec::new();
        for id in self.attachments().await? {
            if let Some((since, outcome)) = self.get(key("mirror-deferred", &id)?).await? {
                waits.push((id, since, outcome));
            }
        }
        Ok(waits)
    }
}
