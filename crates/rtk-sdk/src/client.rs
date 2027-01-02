//! The broker client (§4.9, §5): one owned driver task runs one session at a time over any
//! [`FrameTransport`], and reconnects with bounded, jittered backoff when the session is lost.
//!
//! A session starts with proof of possession: the device certifies a fresh session key over
//! the transcript of its hello and the broker's signed challenge (which carries both capability
//! offers and the selection), binding the TLS exporter on native direct TLS. From then on every
//! frame this device sends travels in a [`FrameBatch`] signed with the session key, carried as
//! one [`SessionBatch`] frame. A device that keeps the authority feeds and holds old ones reads
//! them first. The session then resumes every space from its cursor (burn feed first
//! is the broker's catch-up order), flushes the outbox with the entries' stable idempotency
//! keys, and feeds every delivery through the validation pipeline.
//!
//! An endpoint that finds a space's sequence at the broker behind what it already holds reports
//! `broker-record-regressed`, holds what it would send in that space (no authority action is
//! resent blindly) and starts no E2/E3 work through this broker until the regression is resolved
//! (§4.6, §19). Each space is released on its own: one that is held, or not read up to date yet,
//! keeps nobody waiting in the others (`outbox::sendable` names what has to wait for another
//! space).
//!
//! An item this endpoint's own storage or runtime fails to apply ends the session, so that the
//! next one resumes from the cursor and the broker delivers it again. That recovery is bounded
//! (§10.1: retries are bounded, and a message is quarantined after N failed handling attempts):
//! after [`MAX_APPLY_ATTEMPTS`] failed attempts at one item, or at once when the endpoint's MLS
//! state or a record it stored is corrupt, the client stops with [`ClientStatus::DeliveryHeld`]
//! and the cursor still before the item. A client started again resumes from there and tries
//! again.
//!
//! A queued message this endpoint's own storage or runtime fails to prepare for sending ends the
//! session in the same way, and is bounded in the same way: after [`MAX_APPLY_ATTEMPTS`] failed
//! preparations of it, or at once when a record it needs is corrupt, the client stops with
//! [`ClientStatus::SendHeld`]. The message stays queued and durable, so a client started again
//! prepares and sends it. So does a message whose refusal by the broker the endpoint fails to
//! record: it stays queued, is sent again with the next session and refused again, until the
//! bound is spent. So does a member's removal of itself from a space that this endpoint's own
//! storage or runtime keeps it from queueing: the pass goes on for the other spaces and sends
//! what it prepared, and the failure ends the session and is counted against the space.
//!
//! The steps of a session that only this endpoint's own storage or runtime can fail are bounded
//! in the same way: opening the session (reading the identity and the spaces), resuming the
//! spaces from their cursors, and reporting the receipts and typed denials queued for the broker.
//! A fault in one ends the session, until the bound on failures of that step is spent (a step
//! that works again starts its count over) or the fault is one no retry mends; then the client
//! stops with [`ClientStatus::SessionHeld`]. Nothing is lost: the queued reports, the queued
//! messages and the cursors are as they were, and a client started again takes the step again.
//! A connection that fails is not counted: the client keeps reconnecting, with the backoff below.
//!
//! Between attempts to reconnect the client waits an exponentially growing delay, from 25 ms to
//! five seconds, and jitters it: the wait is drawn from the endpoint's own randomness in the
//! upper half of the delay, so that clients cut off together do not come back together (§10.1:
//! retries are bounded and use exponential backoff with jitter).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures::{StreamExt, stream::FuturesOrdered};
use rtk_crypto::{KeyClass, SigningKey};
use rtk_proto::{
    AttemptAck, AttemptAppend, BrokerChallenge, BurnRequest, CapabilityOffer, ClientHello, Cursor,
    CursorEnd, CursorRead, Deliver, Denial, EvidenceEvent, Frame, FrameBatch, FrameTransport,
    Overloaded, Receipts, Refused, SendAccepted, SessionClose, SessionId, SessionProof,
    SessionProve, SessionReady, SessionResume, Signed, caps,
};
use rtk_types::{CapabilityId, DurationMs, HasOutcome, Outcome, Seq, SpaceId, Timestamp};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::endpoint::Endpoint;
use crate::error::{Result, SdkError};
use crate::outbox::{self, OutboxId, OutboxStatus};
use crate::receive;
use crate::space::{self, SpaceState};
use crate::store::kind;
use crate::succession::Route;
use crate::transmission::{Admission, RESPONSE_LIMIT};

/// The operation of a session-key-signed frame batch carried as one frame.
pub const SESSION_BATCH_OP: &str = "session.batch";

/// The envelope of a session-signed [`FrameBatch`] on a frame transport.
pub struct SessionBatch;

impl SessionBatch {
    /// Wrap a signed batch as one frame under `core.signature-binding`.
    pub fn wrap(batch: &Signed<FrameBatch>) -> Result<Frame> {
        Ok(Frame {
            cap: caps::SIGNATURE_BINDING
                .parse()
                .map_err(|_| SdkError::Invalid("capability id"))?,
            op: SESSION_BATCH_OP.into(),
            corr: 0,
            body: rtk_codec::to_vec(batch)?,
        })
    }

    /// Whether `frame` is a session batch.
    pub fn is(frame: &Frame) -> bool {
        frame.cap.as_str() == caps::SIGNATURE_BINDING && frame.op == SESSION_BATCH_OP
    }

    /// Decode a session batch frame (the signature is checked by the receiver).
    pub fn open(frame: &Frame) -> Result<Signed<FrameBatch>> {
        if !Self::is(frame) {
            return Err(SdkError::Outcome(Outcome::Malformed));
        }
        Ok(rtk_codec::from_slice_with_limits(
            &frame.body,
            rtk_codec::Limits {
                max_size: frame.body.len(),
                ..rtk_codec::Limits::DEFAULT
            },
        )?)
    }
}

/// Opens one transport to the broker, with the TLS exporter value when the binding is native
/// direct TLS (none behind a terminating proxy or in memory).
pub trait Connector: Send + 'static {
    /// The transport type.
    type Transport: FrameTransport + 'static;
    /// Deployment policy (§23.2). These capabilities must be both selected and proven
    /// by the broker. Read once before dialing so reconnects cannot weaken the policy.
    fn required_proven(&self) -> &[CapabilityId] {
        &[]
    }

    /// The trusted connector must independently establish the build and configuration
    /// currently serving this connection for the pinned broker key. A peer-supplied
    /// manifest alone is insufficient. Return None whenever that binding is unknown.
    fn broker_evidence(
        &self,
        _broker: &rtk_crypto::VerifyingKey,
    ) -> Option<&rtk_labels::VerifiedManifest> {
        None
    }

    /// Connect. Stopping the client drops a pending connection future.
    fn connect(
        &mut self,
    ) -> impl Future<Output = Result<(Self::Transport, Option<[u8; 32]>)>> + Send;
}

/// Where the client stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientStatus {
    /// Dialing or authenticating.
    Connecting,
    /// A session is established.
    Connected {
        /// The session.
        session: SessionId,
    },
    /// The last session ended; the client retries.
    Disconnected(Option<Outcome>),
    /// The broker's record of a space is behind what this endpoint holds:
    /// `broker-record-regressed`. Nothing goes out in that space and no E2/E3 work starts. The
    /// session goes on for the other spaces.
    BrokerRegressed {
        /// The space.
        space: SpaceId,
        /// The highest sequence this endpoint holds.
        held: Seq,
        /// The broker's sequence.
        broker: Seq,
    },
    /// The endpoint could not apply the item at `seq` of `space` in [`MAX_APPLY_ATTEMPTS`]
    /// sessions, or found its MLS state or a record it stored corrupt, and the client stopped
    /// reconnecting. The cursor stays before the item, so neither it nor anything after it in
    /// its space is applied (a mandatory control is never skipped); nothing is denied. A client
    /// started again resumes from the cursor and tries again.
    DeliveryHeld {
        /// The space.
        space: SpaceId,
        /// The position of the item that could not be applied.
        seq: Seq,
        /// The typed outcome of the last failure.
        outcome: Outcome,
    },
    /// The endpoint could not prepare a queued message for sending, or record the broker's
    /// refusal of it, or queue the removal of a member that left a space, in
    /// [`MAX_APPLY_ATTEMPTS`] sessions, or found its MLS state or a record it stored corrupt, and
    /// the client stopped reconnecting. The message stays queued and durable, and so does
    /// everything queued behind it in its space (sends in a space go in order); nothing is failed
    /// or told to anyone. A client started again prepares it again and sends it, and records the
    /// refusal if the broker refuses it again.
    SendHeld {
        /// The space of the message, when the failure was tied to one.
        space: Option<SpaceId>,
        /// The message that could not be prepared, when the failure was tied to one: a failure
        /// of the space as a whole, or of the outbox as a whole, names none.
        entry: Option<OutboxId>,
        /// The typed outcome of the last failure.
        outcome: Outcome,
    },
    /// The endpoint's own storage or runtime failed a step of the session in
    /// [`MAX_APPLY_ATTEMPTS`] sessions, or found a record the step needs corrupt, and the client
    /// stopped reconnecting. Nothing is lost, denied or failed: the receipts and denials queued
    /// for the broker, the queued messages and the cursors are as they were. A client started
    /// again takes the step again. A broker-confirmed duplicate instead holds device
    /// startup immediately and persists that refusal across restarts (§4.4).
    SessionHeld {
        /// The step that could not be taken.
        step: SessionStep,
        /// The typed outcome of the last failure.
        outcome: Outcome,
    },
    /// Closed by its owner.
    Closed,
}

/// Authority frames name the journal, not the optional mechanism. Check
/// after dequeue so a waiting registration cannot outlive its permission.
async fn control_allowed(endpoint: &Endpoint, frame: &Frame) -> Result<()> {
    if frame.is::<rtk_broker::wire::NotifyDeclare>() {
        endpoint.require_mechanism("bridge.notify.fixed").await?;
    }
    // Ping uses the authority envelope. Owners can still inspect, list and remove
    // their registrations after withdrawal.
    if frame.is::<rtk_broker::wire::PingHook>()
        && !matches!(
            frame.open::<rtk_broker::wire::PingHook>()?.action,
            rtk_broker::wire::PingHookAction::Inspect(_)
        )
    {
        endpoint.require_mechanism("webhook.ping").await?;
    }
    Ok(())
}

/// The space in which the broker would sequence what `frame` asks for. The outbox holds messages in
/// a space whose record is short (§19); these take a position there without passing through it.
fn sequenced_in(frame: &Frame) -> Result<Option<SpaceId>> {
    use rtk_broker::wire::{
        BurnSubmit, MembershipCommit, PolicyChange, RelayedCommit, RelayedSend,
    };
    use rtk_broker::{floor::FloorChange, request_control::ForceClose};
    Ok(if frame.is::<MembershipCommit>() {
        let commit: MembershipCommit = frame.open()?;
        Some(commit.header.statement.space)
    } else if frame.is::<RelayedCommit>() {
        let relayed: RelayedCommit = frame.open()?;
        Some(relayed.commit.statement.header.statement.space)
    } else if frame.is::<RelayedSend>() {
        let relayed: RelayedSend = frame.open()?;
        Some(relayed.message.statement.header.statement.space)
    } else if frame.is::<PolicyChange>() {
        Some(frame.open::<PolicyChange>()?.space)
    } else if frame.is::<FloorChange>() {
        Some(frame.open::<FloorChange>()?.space)
    } else if frame.is::<ForceClose>() {
        Some(frame.open::<ForceClose>()?.space)
    } else if frame.is::<rtk_broker::wire::ProjectionBurn>() {
        Some(
            frame
                .open::<rtk_broker::wire::ProjectionBurn>()?
                .target
                .space,
        )
    } else if frame.is::<BurnSubmit>() {
        Some(frame.open::<BurnSubmit>()?.request.statement.target.space)
    } else {
        None
    })
}

impl ClientStatus {
    /// Whether a session is established. One whose broker lost part of a space goes on for the
    /// other spaces; [`BrokerClient::request`] refuses what would be sequenced in that one. The loss
    /// of the broker's record of this device itself does not show here: the requests that bring the
    /// two together again need the session, and until a person takes that loss the outbox holds
    /// every message.
    pub fn in_session(&self) -> bool {
        matches!(
            self,
            ClientStatus::Connected { .. } | ClientStatus::BrokerRegressed { .. }
        )
    }
}

/// A step of a session that this endpoint's own storage or runtime can fail. The failures of each
/// step are counted on their own, against the bound of [`MAX_APPLY_ATTEMPTS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SessionStep {
    /// Opening the session: reading the identity and the spaces the handshake and the resume
    /// are made from.
    Start,
    /// Resuming the spaces: reading their cursors, and which of them this device leaves.
    Resume,
    /// Reporting the receipts and typed denials queued for the broker, and clearing them once
    /// they are sent, and asking how the pending quorum wakes stand.
    Reports,
}

enum Command {
    Domain {
        frame: Frame,
        reply: oneshot::Sender<Result<Frame>>,
    },
    Evidence {
        space: SpaceId,
        approvals_through: Option<Seq>,
        event: Box<EvidenceEvent>,
        reply: oneshot::Sender<Result<AttemptAck>>,
    },
    Control {
        frame: Frame,
        reply: oneshot::Sender<Result<Frame>>,
    },
    /// End the session and authenticate a new one: the device key changed (§4.5).
    Reconnect,
}

impl Command {
    /// A request that never reached a session has a definite answer.
    fn offline(self) {
        match self {
            Self::Evidence { reply, .. } => {
                let _ = reply.send(Err(Outcome::JournalUnavailable.into()));
            }
            Self::Control { reply, .. } | Self::Domain { reply, .. } => {
                let _ = reply.send(Err(Outcome::TargetUnavailable.into()));
            }
            Self::Reconnect => {}
        }
    }
}

/// Stop has its own slot so even a full queue cannot keep a dial alive.
/// In a session, finish commands already accepted before sending session.close.
struct Commands {
    queue: mpsc::Receiver<Command>,
    stop: Arc<tokio::sync::Notify>,
}

impl Commands {
    async fn recv(&mut self) -> Option<Command> {
        tokio::select! {
            biased;
            () = self.stop.notified() => self.queue.close(),
            command = self.queue.recv() => return command,
        }
        self.queue.recv().await
    }
}

/// The broker client: a handle on one owned driver task. Dropping it aborts the task.
pub struct BrokerClient {
    commands: mpsc::Sender<Command>,
    stop: Arc<tokio::sync::Notify>,
    /// Holds at most one request to send the outbox, however many callers ask: it never takes
    /// a place in the bounded command queue from a request that needs an answer.
    flush: Arc<tokio::sync::Notify>,
    status: watch::Receiver<ClientStatus>,
    // Burn replay also reports losses. Only the driver keeps the channel open.
    pub(crate) status_tx: std::sync::Weak<watch::Sender<ClientStatus>>,
    pub(crate) endpoint: Endpoint,
    /// A dedicated connection to one successor, or the home connection.
    pub(crate) successor_space: Option<SpaceId>,
    native: bool,
    tasks: JoinSet<()>,
}

const COMMAND_CAPACITY: usize = 64;
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// How long a session waits for the authority feeds before it goes on without them.
const FEEDS_DEADLINE: Duration = Duration::from_secs(20);
const SEND_WINDOW: usize = 32;
const SESSION_LIFETIME: DurationMs = DurationMs::from_hours(1);
const INITIAL_BACKOFF: Duration = Duration::from_millis(25);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const MAINTENANCE_TICK: Duration = Duration::from_millis(100);
/// The longest an idle session goes without looking for work that only time makes due.
const IDLE_PASS: Duration = Duration::from_secs(1);
/// How long a session waits before it asks again for reports the broker could not give it.
const KEPT_RETRY: Duration = Duration::from_secs(5);
/// Execution-evidence appends awaiting the broker's acknowledgment at once, at most: past it an
/// append is refused with `overloaded` until acknowledgments arrive (§10.3).
const EVIDENCE_WINDOW: usize = 64;
/// How long an evidence append waits for its acknowledgment before it is answered
/// `journal-unavailable`. The append may still land: its stable deduplication key makes a
/// retry recognize it (§19).
const EVIDENCE_ACK_DEADLINE: Duration = Duration::from_secs(30);
/// N of §10.1 ("poison-message quarantine applies after N failed handling attempts") for this
/// endpoint's own handling of one item: applying a sequenced item at the cursor, preparing a
/// queued message for sending, or taking a step of the session. After this many failed attempts,
/// a session apart with the reconnect backoff between them, the client stops retrying and holds
/// (spec 09 §3.2–3.3, "not retried further"). The PRD gives N no value (spec 09 §5: an
/// operational default). Its poison rule is carried out for agent handling and egress by
/// `rtk-delivery`; neither handling is either, and nothing is skipped or failed: the cursor stays
/// before the item, so a mandatory control that cannot be applied is not passed over, the message
/// stays queued, so a send that cannot be prepared is neither lost nor refused, and the reports
/// stay queued, so a receipt or denial that cannot be sent is sent when the client is started
/// again.
pub const MAX_APPLY_ATTEMPTS: u32 = 8;

/// How long a partner's broker has for the two answers that all its spaces wait for, and how long a
/// round goes on to begin with another of its spaces.
const PARTNER_LIMIT: Duration = Duration::from_secs(20);
/// How long one space of a partner's may take in a round. What was read of its burns stays read.
const PARTNER_SPACE_LIMIT: Duration = Duration::from_secs(60);

pub(crate) struct DisclosureSession(mpsc::WeakSender<Command>);

impl Endpoint {
    pub(crate) async fn journal_disclosure(&self, event: rtk_proto::AttemptEvent) -> Result<()> {
        let commands = self
            .inner
            .disclosure_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|session| session.0.upgrade())
            .ok_or(Outcome::JournalUnavailable)?;
        let intent = event.disclosure().ok_or(Outcome::Malformed)?;
        let space = intent.statement.space;
        let attempt = intent.statement.attempt_id;
        let ack = BrokerClient::append_on(
            &commands,
            space,
            EvidenceEvent::Attempt(Box::new(event)),
            None,
        )
        .await?;
        if ack.attempt_id != attempt || ack.position == 0 {
            return Err(Outcome::JournalUnavailable.into());
        }
        Ok(())
    }
}

impl BrokerClient {
    /// Fetch a nonce-bound authority snapshot from the live native broker, then apply its
    /// signature and monotonic-head checks through the SDK's existing feed evaluator.
    pub async fn refresh_authority(&self) -> Result<()> {
        self.synchronize_burns().await?;
        if crate::secret_gate::refresh_authority(&self.endpoint, self).await?
            && let Some(space) = self.successor_space
        {
            // A new snapshot can name burns after the last page we saw.
            // Read their proofs before judging the scoped feed incomplete.
            self.synchronize_burns_in(vec![space]).await?;
            self.endpoint.run(move |ctx| {
                if crate::burn_sync::pending(ctx, space)? {
                    return Err(SdkError::RecoveryStep {
                        outcome: Outcome::PolicyInputStale,
                        reason: "A reported deletion still needs its proof. Ask the replacement operator to restore the signed burn history and let the device catch up.",
                    });
                }
                Ok(())
            }).await?;
        }
        Ok(())
    }

    /// [`refresh_authority`](Self::refresh_authority) for a single secret use: the same current
    /// revocation, burn and KT heads in one round trip, and the burn feed's own replay only when
    /// a burn is waiting for it.
    pub async fn refresh_use_authority(&self) -> Result<()> {
        if crate::secret_gate::refresh_authority(&self.endpoint, self).await? {
            self.synchronize_burns().await?;
        }
        Ok(())
    }
    /// Send a device-signed domain request inside the authenticated session. The domain
    /// owns its wire types and verifies the returned statement. No automatic retry occurs:
    /// after an ambiguous disconnect a caller must use its domain's idempotency contract.
    /// Requests and pending responses share the bounded evidence window. A request for a
    /// withdrawn mechanism is refused here (§23.4).
    pub async fn domain_request<T>(
        &self,
        cap: rtk_types::CapabilityId,
        op: String,
        request: T,
    ) -> Result<Frame>
    where
        T: rtk_proto::Statement + serde::Serialize + Send + 'static,
    {
        let frame = self
            .endpoint
            .run(move |ctx| domain_frame(ctx, cap, op, request))
            .await?;
        self.domain(frame).await
    }

    /// Send a frame made by [`domain_frame`] and wait for its answer.
    pub(crate) async fn domain(&self, frame: Frame) -> Result<Frame> {
        rtk_env::log::observe(
            rtk_env::log::Step::Broker,
            Some(EVIDENCE_ACK_DEADLINE),
            async {
                let (reply, response) = oneshot::channel();
                self.commands
                    .try_send(Command::Domain { frame, reply })
                    .map_err(|e| match e {
                        mpsc::error::TrySendError::Full(_) => {
                            SdkError::Outcome(Outcome::Overloaded)
                        }
                        mpsc::error::TrySendError::Closed(_) => {
                            SdkError::Outcome(Outcome::TargetUnavailable)
                        }
                    })?;
                tokio::time::timeout(EVIDENCE_ACK_DEADLINE, response)
                    .await
                    .map_err(|_| SdkError::Outcome(Outcome::TimedOut))?
                    .map_err(|_| SdkError::Outcome(Outcome::OutcomeUnknown { reason: None }))?
            },
        )
        .await
    }

    /// Start the driver for `endpoint` over connections from `connector`.
    pub fn start<C: Connector>(endpoint: Endpoint, connector: C) -> BrokerClient {
        Self::start_sending(endpoint, connector, true, false, None)
    }

    /// Establish the authenticated control channel before publishing initial space records.
    /// The outbox and cursor resume are held until `flush`, including across reconnects.
    pub fn start_bootstrap<C: Connector>(endpoint: Endpoint, connector: C) -> BrokerClient {
        Self::start_sending(endpoint, connector, false, true, None)
    }

    /// Start the standalone gateway's native membership binding.
    #[cfg(feature = "gateway")]
    pub fn start_gateway<C: Connector>(endpoint: Endpoint, connector: C) -> BrokerClient {
        Self::start_sending(endpoint, connector, true, true, None)
    }

    /// Connect directly to the appointed broker of this space. The connector
    /// supplies transport only. The locally verified appointment supplies the key.
    pub fn start_successor<C: Connector>(
        endpoint: Endpoint,
        connector: C,
        space: SpaceId,
    ) -> BrokerClient {
        Self::start_sending(endpoint, connector, true, true, Some(space))
    }

    fn start_sending<C: Connector>(
        endpoint: Endpoint,
        connector: C,
        sending: bool,
        native: bool,
        space: Option<SpaceId>,
    ) -> BrokerClient {
        let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
        *endpoint
            .inner
            .disclosure_session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(DisclosureSession(commands.downgrade()));
        let stop = Arc::new(tokio::sync::Notify::new());
        let flush = Arc::new(tokio::sync::Notify::new());
        let (status_tx, status) = watch::channel(ClientStatus::Connecting);
        let status_tx = Arc::new(status_tx);
        let reports = Arc::downgrade(&status_tx);
        let driver = drive(
            endpoint.clone(),
            connector,
            Commands {
                queue: receiver,
                stop: stop.clone(),
            },
            flush.clone(),
            status_tx.clone(),
            sending,
            (native, space),
        );
        let handle = || BrokerClient {
            status_tx: reports.clone(),
            commands: commands.clone(),
            stop: stop.clone(),
            flush: flush.clone(),
            status: status.clone(),
            endpoint: endpoint.clone(),
            successor_space: space,
            native,
            tasks: JoinSet::new(),
        };
        let mut owner = handle();
        let reader = handle();
        owner.tasks.spawn(async move {
            // The reader uses this session and ends with it, even during replay.
            tokio::select! {
                () = driver => {}
                () = reader.refresh_quotes() => {}
                () = reader.keep_grants() => {}
                () = reader.keep_vouched() => {}
            }
            drop(reader);
            drop(status_tx);
        });
        owner
    }

    /// End the current session and authenticate a new one with the endpoint's identity as it
    /// stands now: after a device-key rotation the broker knows this device by its new key.
    pub fn reconnect(&self) {
        let _ = self.commands.try_send(Command::Reconnect);
    }

    /// A receiver of status changes.
    pub fn status(&self) -> watch::Receiver<ClientStatus> {
        self.status.clone()
    }

    /// The session requests go through now. `None` while there is none, or while the broker's record
    /// of a space is behind this endpoint's.
    pub(crate) fn session(&self) -> Option<SessionId> {
        match &*self.status.borrow() {
            ClientStatus::Connected { session } => Some(*session),
            _ => None,
        }
    }

    /// Compare the freshly reopened endpoint against the authenticated broker before allowing
    /// MLS state to advance. This read never overwrites the broker's high-water mark.
    pub async fn synchronize_endpoint(&self) -> Result<crate::StartupState> {
        // The relay answers from its cache. Bound the entire optional round, including
        // unreachable sequencers. Maintenance continues the exchange after attachment.
        let _ = tokio::time::timeout(Duration::from_secs(1), self.exchange_counts()).await;
        self.compare_counts().await
    }

    pub(crate) async fn compare_counts(&self) -> Result<crate::StartupState> {
        let peers = self.member_counts().await?;
        let challenge = self.endpoint.startup_challenge().await?;
        let frame = self
            .domain_request(
                caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Invalid("capability"))?,
                "endpoint.startup".into(),
                challenge,
            )
            .await?;
        self.endpoint
            .synchronize_startup(rtk_codec::from_slice(&frame.body)?, peers)
            .await
    }

    /// Take part in the spaces that partners' brokers sequence (§18.1): read each one's authority
    /// feeds and compare this device's state with what it has seen of it, once in the life of this
    /// process. Until that is done the spaces of that broker wait. Then, space by space, replay the
    /// burns, and return to a space that an older copy of the state gave up.
    ///
    /// Nothing of the own broker's waits for it, so a driver calls this apart from the upkeep of
    /// home, when [`Endpoint::partners_due`] says so. The partners are asked at the same time. One
    /// that is away is asked again with the next call, and one that is slow goes on there with the
    /// space after the last.
    pub async fn follow_partners(&self) -> Result<()> {
        let awaited = self
            .endpoint
            .run(|ctx| crate::succession::awaited(ctx))
            .await?;
        for space in awaited {
            let moved = tokio::time::timeout(PARTNER_LIMIT, self.follow_move(space)).await;
            if let Err(error) = moved.unwrap_or(Err(Outcome::TimedOut.into())) {
                // The replacement may not be serving yet, or the own operator has yet to add it as a
                // peer. The other spaces go on.
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Session,
                    "a partner's conversation has another server now, and it did not confirm that yet. If this stays, ask your server's operator to add the replacement beside the lost server",
                    space,
                    outcome = error.outcome()
                );
            }
        }
        let partners = self
            .endpoint
            .run(|ctx| crate::sequencer::partners(ctx))
            .await?;
        let followed =
            futures::future::join_all(partners.into_iter().map(|partner| self.follow(partner)));
        for done in followed.await {
            match done {
                Ok(()) => {}
                Err(error) if receive::item_error(&error) => {
                    rtk_env::log::failure(rtk_env::log::Step::Session, &error.outcome());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Take the appointment of the server that a partner's `space` moved to (§18.4), once that server
    /// installed it. The home broker passes the questions on. It cannot answer them: the votes and
    /// the receipt are checked here.
    async fn follow_move(&self, space: SpaceId) -> Result<()> {
        let Some(proposal) = crate::succession::pending(&self.endpoint, space).await? else {
            return Ok(());
        };
        let successor = proposal.successor;
        let org = self
            .endpoint
            .run(move |ctx| {
                Ok(crate::sequencer::partner(ctx.tx, space)?
                    .ok_or(Outcome::Fenced)?
                    .org)
            })
            .await?;
        // It may have replaced the key that this device voted for.
        self.follow_appointed_keys(space, org, successor).await?;
        let (key, nonce, challenge) = self
            .endpoint
            .run(move |ctx| {
                let state = crate::recovery_evidence::one_space(ctx, space)?;
                let nonce = ctx.random();
                Ok((
                    crate::server_keys::newest(ctx.tx, successor)?,
                    nonce,
                    crate::StartupChallenge {
                        nonce,
                        local: Signed::sign(state, ctx.inner.keys().signing())?,
                    },
                ))
            })
            .await?;
        let evidence = self
            .domain_request(signature_binding()?, "endpoint.startup".into(), challenge)
            .await?;
        crate::succession::compare(
            &self.endpoint,
            space,
            key,
            nonce,
            rtk_codec::from_slice(&evidence.body)?,
        )
        .await?;
        let installed = self
            .ask_about(rtk_broker::succession::INSTALLED, space)
            .await?;
        let (decision, installed) = rtk_codec::from_slice(&installed)?;
        self.endpoint
            .adopt_succession(proposal, decision, installed)
            .await
    }

    /// Follow the key changes of the server that members appointed to a partner's `space`, from the
    /// key they voted for.
    async fn follow_appointed_keys(
        &self,
        space: SpaceId,
        org: rtk_types::OrgId,
        appointed: rtk_crypto::VerifyingKey,
    ) -> Result<()> {
        let news = self.ask_about(rtk_broker::succession::KEYS, space).await?;
        if news.is_empty() {
            return Ok(());
        }
        self.endpoint
            .follow_partner_keys(org, Some(appointed), news)
            .await
    }

    /// Ask the server that orders `space` one of the questions that name only a space.
    async fn ask_about(&self, op: &str, space: SpaceId) -> Result<Vec<u8>> {
        let frame = Frame {
            cap: signature_binding()?,
            op: op.into(),
            corr: 0,
            body: rtk_codec::to_vec(&space)?,
        };
        let reply = self.domain(frame).await?;
        if reply.op != op {
            return Err(Outcome::Malformed.into());
        }
        Ok(reply.body)
    }

    async fn follow(&self, partner: crate::sequencer::Partner) -> Result<()> {
        let began = tokio::time::Instant::now();
        // The two answers every space there waits for come first, however many there are.
        let heard = tokio::time::timeout(PARTNER_LIMIT, self.listen_to(partner))
            .await
            .unwrap_or(Err(Outcome::TimedOut.into()));
        if let Err(error) = heard {
            let appointed = self
                .endpoint
                .run(move |ctx| crate::sequencer::appointed_to(ctx.tx, &partner))
                .await?;
            // One that signs with another key than the members voted for has to show the change. The
            // next round then asks the same questions again.
            if error.outcome() == Outcome::SignatureInvalid
                && let Some(space) = appointed
            {
                self.follow_appointed_keys(space, partner.org, partner.key)
                    .await?;
            }
            return Err(error);
        }
        rtk_env::failpoints::rendezvous("partner.feeds_read").await;
        let mut failure = None;
        let round = self
            .endpoint
            .run(move |ctx| crate::sequencer::round(ctx, &partner))
            .await?;
        let last = round.last().copied();
        for space in round {
            let done = async {
                self.synchronize_burns_in(vec![space]).await?;
                // Only its deletions go on where the space was opened anew.
                if self
                    .endpoint
                    .run(move |ctx| crate::succession::retired(ctx.tx, space))
                    .await?
                {
                    return Ok(());
                }
                self.endpoint.return_to_partner(self, space).await?;
                // Asked again each time, because a file can go missing later too.
                if self
                    .endpoint
                    .run(move |ctx| Ok(crate::succession::current(ctx.tx, space)?.is_some()))
                    .await?
                {
                    let lost = self.ask_about(rtk_broker::succession::FILES, space).await?;
                    self.endpoint
                        .note_lost_files(space, rtk_codec::from_slice(&lost)?)
                        .await?;
                }
                Ok(())
            };
            let done = tokio::time::timeout(PARTNER_SPACE_LIMIT, done).await;
            if let Err(error) = done.unwrap_or(Err(Outcome::TimedOut.into())) {
                failure.get_or_insert(error);
            }
            let open = (Some(space) != last).then_some(space);
            self.endpoint
                .run(move |ctx| {
                    crate::sequencer::reached(ctx, &partner, open);
                    Ok(())
                })
                .await?;
            if began.elapsed() >= PARTNER_LIMIT {
                break;
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn listen_to(&self, partner: crate::sequencer::Partner) -> Result<()> {
        // The feeds come before the comparison: what waited in those spaces is judged under them as
        // it comes in, and it comes once the comparison is done.
        let fed = crate::secret_gate::read_feeds_of(&self.endpoint, self, Some(partner)).await;
        // A space that removed this device while it was away refuses the question about all of them,
        // until the device has read its removal there. So it reads on under what it has.
        let refused = matches!(&fed, Err(error) if error.outcome() == Outcome::NotFound);
        self.endpoint
            .run_changed(move |ctx| {
                crate::sequencer::set_unfed(ctx, &partner, refused);
                Ok(())
            })
            .await?;
        if !refused {
            fed?;
        }
        if !self
            .endpoint
            .run(move |ctx| Ok(crate::sequencer::is_compared(ctx, &partner)))
            .await?
        {
            self.compare_with(partner).await?;
        }
        Ok(())
    }

    async fn compare_with(&self, partner: crate::sequencer::Partner) -> Result<()> {
        let challenge = self.endpoint.partner_challenge(partner).await?;
        let nonce = challenge.nonce;
        let evidence = self
            .domain_request(signature_binding()?, "endpoint.startup".into(), challenge)
            .await?;
        let evidence = rtk_codec::from_slice(&evidence.body)?;
        self.endpoint
            .compare_with_partner(partner, nonce, evidence)
            .await
    }

    /// Publish a device's current monotonic state after initial space publication.
    pub async fn register_endpoint_state(&self) -> Result<()> {
        let cap = caps::SIGNATURE_BINDING
            .parse()
            .map_err(|_| SdkError::Invalid("capability"))?;
        if let Some(space) = self.successor_space {
            // A scoped burn advances the device counter too. Acknowledge
            // only this space and never mark the home registration done.
            let state = self
                .endpoint
                .run(move |ctx| {
                    crate::succession::require_ready(ctx, space)?;
                    crate::recovery_evidence::one_space(ctx, space)
                })
                .await?;
            let frame = self
                .domain_request(cap, rtk_broker::endpoint_state::OBSERVE_SPACE.into(), state)
                .await?;
            return Ok(rtk_codec::from_slice(&frame.body)?);
        }
        let state = self.endpoint.device_state().await?;
        let generation = state.statement.generation;
        let frame = self
            .domain_request(cap, "endpoint.register".into(), state.statement)
            .await?;
        let () = rtk_codec::from_slice(&frame.body)?;
        self.endpoint
            .run(move |ctx| crate::recovery_evidence::confirmed(ctx.tx, generation))
            .await
    }

    /// Wait until a session is established.
    pub async fn connected(&self, timeout: Duration) -> Result<()> {
        let mut status = self.status.clone();
        tokio::time::timeout(timeout, async {
            loop {
                match &*status.borrow_and_update() {
                    status if status.in_session() => return Ok(()),
                    ClientStatus::SessionHeld {
                        outcome: Outcome::DeviceDuplicate,
                        ..
                    } => return Err(Outcome::DeviceDuplicate.into()),
                    ClientStatus::SessionHeld {
                        outcome:
                            outcome @ (Outcome::UnsupportedRequirement { .. }
                            | Outcome::CapabilityWithdrawn { .. }),
                        ..
                    } => return Err(outcome.clone().into()),
                    _ => {}
                }
                status
                    .changed()
                    .await
                    .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?;
            }
        })
        .await
        .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?
    }

    /// Ask the driver to send what the outbox holds now.
    pub fn flush(&self) {
        self.flush.notify_one();
    }

    /// Wait until an outbox entry is accepted (or fails with a typed refusal).
    pub async fn wait_accepted(&self, id: OutboxId, timeout: Duration) -> Result<Seq> {
        let mut changes = self.endpoint.changes();
        self.flush();
        let accepted = tokio::time::timeout(timeout, async {
            loop {
                match self.endpoint.known_status(id).await? {
                    Some(OutboxStatus::Accepted { seq }) => return Ok(seq),
                    Some(OutboxStatus::Failed(outcome)) => return Err(outcome.into()),
                    // This session reads the log, which settles what is not known yet.
                    Some(OutboxStatus::Queued | OutboxStatus::Held(_)) | None => {}
                }
                // A change wakes the driver as well, so only a wait without one asks again.
                if tokio::time::timeout(Duration::from_millis(200), changes.changed())
                    .await
                    .is_err()
                {
                    self.flush();
                }
            }
        })
        .await
        .unwrap_or(Err(SdkError::Outcome(Outcome::DurablyQueued)));
        match (accepted, self.endpoint.outbox_status(id).await?) {
            // Say what it waits for: a broker that answers does not help it.
            (Err(_), OutboxStatus::Held(outcome)) => Err(outcome.into()),
            (Err(_), OutboxStatus::Failed(outcome)) => {
                Err(self.endpoint.send_refusal(id, outcome).await)
            }
            (Err(error), OutboxStatus::Queued) => {
                // Report the state once per wait. An unavailable diagnostic must
                // never change what the caller knows about a durable submission.
                let proposal = self
                    .endpoint
                    .run(move |ctx| {
                        let Some(entry) = outbox::load(ctx.tx, id)? else {
                            return Ok(None);
                        };
                        let space = entry.space;
                        let record = crate::space::load(ctx.tx, space)?;
                        let first = outbox::first_open(ctx, space)?;
                        let waiting = receive::waiting_at_cursor(ctx.tx, space)?;
                        let regressed = crate::contradiction::lost(ctx.tx, space)?;
                        rtk_env::log::note!(
                            Warn,
                            rtk_env::log::Step::Outbox,
                            "the wait for sequencing ended with the submission still queued",
                            space,
                            earlier_submission = first.as_ref().is_some_and(|first| first.id != id),
                            prepared = matches!(entry.state, outbox::EntryState::Prepared { .. }),
                            pending_commit = record.pending_commit.is_some(),
                            operational = record.is_operational(),
                            read_to_end = ctx
                                .inner
                                .read_to_end
                                .contains(&space, Some(record.joined_at)),
                            waiting_at_cursor = waiting,
                            regressed
                        );
                        // A queued control can be behind another draft held by the same
                        // ceremony. Report the head's proposal without consuming a notice.
                        if record.is_operational()
                            && !waiting
                            && !regressed
                            && let Some(first) = first
                            && matches!(first.state, outbox::EntryState::Queued)
                            && ctx.identity()?.credential.statement.kind
                                == rtk_proto::PrincipalKind::Human
                            && outbox::held_by_pre_send(ctx, &first)?
                            && let outbox::SendGate::Paused(id) =
                                outbox::send_gate(ctx, space, Some(first.meta.thread))?
                        {
                            return Ok(Some(id));
                        }
                        Ok(None)
                    })
                    .await;
                if let Ok(Some(proposal)) = proposal
                    && matches!(error, SdkError::Outcome(Outcome::DurablyQueued))
                {
                    return Err(SdkError::CeremonyRequired(proposal));
                }
                Err(error)
            }
            (accepted, _) => accepted,
        }
    }

    /// Read the sequencer position without requesting any deliveries. Published consent
    /// and space policy travel in sealed control messages. Only the independently running
    /// receiver may apply them. A preview can wait for that receiver, never drive it.
    pub async fn preview_current<F: std::future::Future>(
        &self,
        space: SpaceId,
        timeout: Duration,
        reads: F,
    ) -> Result<F::Output> {
        self.preview_current_spaces(space, &[], timeout, reads)
            .await
    }

    /// Wait for every destination under a single time budget. Cursors advance
    /// monotonically. Only after all catch up may the evaluation claim a refresh.
    pub async fn preview_current_spaces<F: std::future::Future>(
        &self,
        primary: SpaceId,
        others: &[SpaceId],
        timeout: Duration,
        reads: F,
    ) -> Result<F::Output> {
        let head = tokio::time::timeout(timeout, async {
            for &space in others {
                self.preview_head(space, timeout).await?;
            }
            self.preview_head(primary, timeout).await
        })
        .await
        .map_err(|_| SdkError::Outcome(Outcome::TimedOut))??;
        Ok(Endpoint::preview_at(head, reads).await)
    }

    async fn preview_head(&self, space: SpaceId, timeout: Duration) -> Result<CursorEnd> {
        Endpoint::preview_reads(async {
            let mut changes = self.endpoint.changes();
            let after = self.endpoint.space_position(space).await?.cursor;
            let end: CursorEnd = self
                .request(
                    &CursorRead {
                        space,
                        after,
                        max: 0,
                    },
                    timeout,
                )
                .await?;
            if end.space != space || end.through < after {
                return Err(Outcome::PolicyInputStale.into());
            }
            while self.endpoint.space_position(space).await?.cursor < end.through {
                changes
                    .changed()
                    .await
                    .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?;
            }
            Ok(end)
        })
        .await
    }

    /// Wait until this device has applied everything that the sequencer has of `space` when it answers.
    /// `timed-out` after `timeout`.
    pub async fn read_through(&self, space: SpaceId, timeout: Duration) -> Result<()> {
        tokio::time::timeout(timeout, async {
            let mut after = self.endpoint.space_position(space).await?.cursor;
            loop {
                let read = CursorRead {
                    space,
                    after,
                    max: 256,
                };
                let end: CursorEnd = self.request(&read, timeout).await?;
                if end.space != space || end.through < after {
                    return Err(Outcome::PolicyInputStale.into());
                }
                if end.through == after {
                    // Later pages can prove burns that fill earlier holes.
                    // Only the local cursor proves that the whole prefix applied.
                    let applied = self.endpoint.space_position(space).await?.cursor;
                    if applied >= after {
                        return Ok(());
                    }
                    // A broker can report a head newer than the page it
                    // read. Without a live subscription nobody will push
                    // that missing suffix. Ask again within our deadline.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    after = applied;
                    continue;
                }
                after = end.through;
            }
        })
        .await
        .unwrap_or(Err(SdkError::Outcome(Outcome::TimedOut)))
    }

    /// Append an execution-evidence event to the broker's journal and wait for its durable
    /// acknowledgment (§10.3). Without a session the answer is `journal-unavailable`.
    pub async fn append_evidence(
        &self,
        space: SpaceId,
        event: EvidenceEvent,
    ) -> Result<AttemptAck> {
        Self::append_on(&self.commands, space, event, None).await
    }

    pub(crate) async fn append_checked(
        &self,
        space: SpaceId,
        event: EvidenceEvent,
        approvals_through: Option<Seq>,
    ) -> Result<AttemptAck> {
        Self::append_on(&self.commands, space, event, approvals_through).await
    }

    async fn append_on(
        commands: &mpsc::Sender<Command>,
        space: SpaceId,
        event: EvidenceEvent,
        approvals_through: Option<Seq>,
    ) -> Result<AttemptAck> {
        let (reply, response) = oneshot::channel();
        commands
            .send(Command::Evidence {
                space,
                approvals_through,
                event: Box::new(event),
                reply,
            })
            .await
            .map_err(|_| SdkError::Outcome(Outcome::JournalUnavailable))?;
        // Dropping the receiver withdraws the request; the session forgets it.
        tokio::time::timeout(EVIDENCE_ACK_DEADLINE, response)
            .await
            .map_err(|_| SdkError::Outcome(Outcome::JournalUnavailable))?
            .map_err(|_| SdkError::Outcome(Outcome::JournalUnavailable))?
    }

    /// Send one domain request over the authenticated session and await its correlated reply.
    /// The driver supplies the correlation ID and signs the batch. This is a single attempt:
    /// losing a reply or connection yields uncertainty, never an automatic mutation retry.
    /// Callers reconcile through the owning operation's deduplication/read contract.
    pub async fn request<B: rtk_proto::FrameBody, R: rtk_proto::FrameBody>(
        &self,
        body: &B,
        timeout: Duration,
    ) -> Result<R> {
        rtk_env::log::observe(rtk_env::log::Step::Broker, Some(timeout), async {
            let frame = Frame::wrap(0, body)?;
            if timeout.is_zero() || frame.encode()?.len() > rtk_proto::MAX_FRAME_LEN {
                return Err(Outcome::Malformed.into());
            }
            // Session lifecycle and durable sends belong to this driver, not a control caller.
            if frame.op.starts_with("session.")
                || matches!(
                    frame.op.as_str(),
                    "send" | "receipts" | "denial" | "attempt.append"
                )
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if !self.status.borrow().in_session() {
                return Err(Outcome::TargetUnavailable.into());
            }
            if let Some(space) = sequenced_in(&frame)? {
                self.endpoint
                    .run(move |ctx| crate::contradiction::require_whole(ctx.tx, space))
                    .await?;
            }
            let (reply, response) = oneshot::channel();
            self.commands
                .try_send(Command::Control { frame, reply })
                .map_err(|error| {
                    SdkError::Outcome(match error {
                        mpsc::error::TrySendError::Full(_) => Outcome::Overloaded,
                        mpsc::error::TrySendError::Closed(_) => Outcome::TargetUnavailable,
                    })
                })?;
            let response = tokio::time::timeout(timeout, response)
                .await
                .map_err(|_| SdkError::Outcome(Outcome::TimedOut))?
                .map_err(|_| SdkError::Outcome(Outcome::OutcomeUnknown { reason: None }))??;
            Ok(response.open()?)
        })
        .await
    }

    /// Submit or poll one authenticated admission handoff.  The broker keeps the response
    /// opaque; only the requester that owns the session can retrieve it.
    pub async fn join_request(
        &self,
        space: rtk_types::SpaceId,
        request: rtk_types::RequestId,
        sealed: Vec<u8>,
        response: Option<Vec<u8>>,
        recipient: Option<rtk_types::PrincipalId>,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>> {
        let accepted: rtk_broker::wire::Accepted = self
            .request(
                &rtk_broker::wire::JoinRequestSubmit {
                    space,
                    sealed,
                    request,
                    response,
                    recipient,
                },
                timeout,
            )
            .await?;
        Ok(accepted.data)
    }

    /// Submit a signed burn request, then wait for its independently authenticated sequence
    /// annotation. The broker returns an authority-journal acknowledgment, not `Accepted`.
    /// Applying a verified global notice erases the receiving endpoint's controlled copy. This call reports
    /// completion only after both observations correlate to the request.
    pub async fn burn(&self, request: Signed<BurnRequest>) -> Result<rtk_proto::SignedAnnotation> {
        let target = request.statement.target;
        let route = self
            .endpoint
            .run(move |ctx| crate::succession::retention_route(ctx.tx, target))
            .await?;
        let authorization = rtk_proto::BurnAuthorization::Explicit(request.clone()).digest()?;
        let ack: rtk_broker::wire::AuthorityAck = self
            .request(
                &rtk_broker::wire::BurnSubmit { request },
                Duration::from_secs(10),
            )
            .await?;
        let endpoint = self.endpoint.clone();
        if route != target.space {
            // A closed log has no new notice position. Correlate the
            // verified journal tombstone and return the original position.
            self.synchronize_space_burns(target.space).await?;
            let annotation = endpoint
                .run(move |ctx| {
                    if crate::facts::proven(ctx.tx, target)?
                        && crate::facts::burn_notice(ctx.tx, target.space, target.seq)?.is_some_and(
                            |n| {
                                n.header_digest == target.header_digest
                                    && (ack.deduplicated || n.authorization_ref == authorization)
                            },
                        )
                        && let Some(annotation) =
                            crate::receive::shown(ctx.tx, target.space, target.seq)?
                        && crate::sequencer::verify_item(ctx, &annotation)?.message_ref() == target
                    {
                        return Ok(annotation);
                    }
                    Err(Outcome::OutcomeUnknown { reason: None }.into())
                })
                .await?;
            if self.native {
                self.register_endpoint_state().await?;
            }
            return Ok(annotation);
        }
        let annotation = tokio::time::timeout(Duration::from_secs(10), async move {
            loop {
                let found = endpoint
                    .run(move |ctx| {
                        if let Some(notice) = ctx.tx.get::<rtk_broker::wire::NoticeDeliver>(
                            "native-burn-notice",
                            &crate::store::seq_key(target.space, target.seq),
                        )? {
                            notice
                                .annotation
                                .verify(&crate::sequencer::key_of(ctx, &notice.annotation)?)
                                .map_err(|_| crate::store::corrupt("burn notice"))?;
                            if notice
                                .notice
                                .digest()
                                .map_err(|_| crate::store::corrupt("burn notice"))?
                                != notice.annotation.statement.header_digest
                            {
                                return Err(crate::store::corrupt("burn notice"));
                            }
                            if let rtk_broker::wire::Notice::Burn(burn) = &notice.notice
                                && burn.space == target.space
                                && burn.seq == target.seq
                                && (ack.deduplicated || burn.authorization_ref == authorization)
                            {
                                return Ok(Some(notice.annotation));
                            }
                        }
                        Ok(None)
                    })
                    .await?;
                if let Some(annotation) = found {
                    return Ok::<_, SdkError>(annotation);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| SdkError::Outcome(Outcome::OutcomeUnknown { reason: None }))??;
        self.endpoint.burn_local(target).await?;
        // Burn deletion advances rollback-sensitive local state. Publish that committed
        // generation before acknowledging this native operation, so an immediate restart
        // does not mistake an unregistered burn for a regressed broker (§4.6, §8.5).
        if self.native {
            self.register_endpoint_state().await?;
        }
        Ok(annotation)
    }

    /// Whether the broker was found regressed.
    pub fn regressed(&self) -> bool {
        matches!(*self.status.borrow(), ClientStatus::BrokerRegressed { .. })
    }

    /// Cancel a pending dial or close the established session, then wait for the driver to end.
    pub async fn stop(&self) -> Result<()> {
        let already_closed = self.commands.is_closed();
        if !already_closed {
            self.stop.notify_one();
        }
        // Admission closes before session.close is sent. Even a second caller
        // must wait for the driver to release its endpoint and status sender.
        let mut status = self.status();
        while status.changed().await.is_ok() {}
        if already_closed {
            return Err(Outcome::TargetUnavailable.into());
        }
        Ok(())
    }

    /// Close the session and observe the driver ending.
    pub async fn close(mut self) {
        self.stop.notify_one();
        while self.tasks.join_next().await.is_some() {}
    }
}

enum SessionEnd {
    Duplicate,
    Closed,
    Lost(Option<Outcome>),
    /// An item cannot be applied; the client stops with the cursor before it.
    Held {
        space: SpaceId,
        seq: Seq,
        outcome: Outcome,
    },
    /// A queued message cannot be prepared; the client stops with the message still queued.
    SendHeld {
        space: Option<SpaceId>,
        entry: Option<OutboxId>,
        outcome: Outcome,
    },
    /// A step of the session cannot be taken; the client stops with everything it holds as it was.
    StepHeld {
        step: SessionStep,
        outcome: Outcome,
    },
}

/// Failed attempts to apply sequenced items, kept across sessions: the bound on the automatic
/// recovery from a failed apply, which is to end the session and be delivered the item again.
#[derive(Default)]
struct ApplyAttempts(BTreeMap<(SpaceId, Seq), u32>);

impl ApplyAttempts {
    /// The item at `at` was applied.
    fn applied(&mut self, at: (SpaceId, Seq)) {
        self.0.remove(&at);
    }

    /// Applying the item at `at` failed with `error`, which ends the session so that the broker
    /// delivers the item again: until the bound is spent, then the client holds.
    fn failed(&mut self, at: (SpaceId, Seq), error: SdkError) -> Result<Option<SessionEnd>> {
        let attempts = count(&mut self.0, at);
        if !spent(attempts, &error) {
            rtk_env::log::retry(
                rtk_env::log::Step::Delivery,
                u64::from(attempts),
                &error.outcome(),
            );
            return Err(error);
        }
        rtk_env::log::failure(rtk_env::log::Step::Delivery, &error.outcome());
        Ok(Some(SessionEnd::Held {
            space: at.0,
            seq: at.1,
            outcome: error.outcome(),
        }))
    }
}

/// What a failed preparation of the outbox is charged to: the queued message being prepared when
/// it failed, with its space; or, when the failure was not tied to a message, its space; or, when
/// it was not tied to a space either, the outbox as a whole.
type Blame = (Option<SpaceId>, Option<OutboxId>);

/// Failed preparations of queued messages, and failures to record the broker's refusal of one,
/// kept across sessions: the bound on the automatic recovery from either, which is to end the
/// session and try again after the reconnect backoff.
#[derive(Default)]
struct SendAttempts {
    prepare: BTreeMap<Blame, u32>,
    settle: BTreeMap<OutboxId, u32>,
}

impl SendAttempts {
    /// A pass over the outbox prepared what it had to, and sent it: whatever failed before did not
    /// fail for good, and the next failure is a first one. That says nothing of the spaces the pass
    /// left out because they were `unread` yet, nor, with any of those, of a fault tied to no space.
    fn prepared(&mut self, unread: &BTreeMap<SpaceId, Seq>) {
        self.prepare.retain(|(space, _), _| match space {
            Some(space) => unread.contains_key(space),
            None => !unread.is_empty(),
        });
    }

    /// The broker's refusal of the message was recorded.
    fn settled(&mut self, id: OutboxId) {
        self.settle.remove(&id);
    }

    /// Recording the broker's refusal of the message failed with `error`, which ends the session:
    /// the next session retries local settlement of a persisted answer until the bound is spent.
    fn unsettled(&mut self, id: OutboxId, error: SdkError) -> Result<Option<SessionEnd>> {
        let attempts = count(&mut self.settle, id);
        if !spent(attempts, &error) {
            rtk_env::log::retry(
                rtk_env::log::Step::Outbox,
                u64::from(attempts),
                &error.outcome(),
            );
            return Err(error);
        }
        rtk_env::log::failure(rtk_env::log::Step::Outbox, &error.outcome());
        Ok(Some(SessionEnd::SendHeld {
            space: None,
            entry: Some(id),
            outcome: error.outcome(),
        }))
    }

    /// Preparing for `blame` failed with `error`, which ends the session so that the next one
    /// prepares again: until the bound is spent, then the client holds. The message stays queued.
    fn failed(&mut self, blame: Blame, error: SdkError) -> Result<Option<SessionEnd>> {
        let attempts = count(&mut self.prepare, blame);
        if !spent(attempts, &error) {
            rtk_env::log::retry(
                rtk_env::log::Step::Outbox,
                u64::from(attempts),
                &error.outcome(),
            );
            return Err(error);
        }
        rtk_env::log::failure(rtk_env::log::Step::Outbox, &error.outcome());
        Ok(Some(SessionEnd::SendHeld {
            space: blame.0,
            entry: blame.1,
            outcome: error.outcome(),
        }))
    }
}

/// Failed steps of sessions, kept across sessions: the bound on the automatic recovery from a
/// failed step, which is to end the session and take the step again after the reconnect backoff.
#[derive(Default)]
struct StepAttempts {
    failed: BTreeMap<SessionStep, u32>,
    /// The step the session is in, from when it starts until it completes.
    current: Option<SessionStep>,
}

impl StepAttempts {
    /// Take `step`, all of it: its failures so far no longer count once it completes, so a pass that
    /// took it in parts would never reach the bound for the later ones. One that fails ends the
    /// session with `current` still naming it, for [`StepAttempts::ended`] to charge.
    async fn take<T>(
        &mut self,
        step: SessionStep,
        run: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        self.current = Some(step);
        let done = run.await?;
        self.current = None;
        self.failed.remove(&step);
        Ok(done)
    }

    /// A session ended on `error`. When it met it in a step, and it is a fault of this endpoint's
    /// own storage or runtime, the step is charged for it: until the bound is spent the session
    /// is lost and the next one takes the step again, then the client holds. A failure of the
    /// connection or of the broker is not counted, nor is one outside every step.
    fn ended(&mut self, error: SdkError) -> SessionEnd {
        let outcome = error.outcome();
        let Some(step) = self.current.take().filter(|_| local_fault(&error)) else {
            return SessionEnd::Lost(Some(outcome));
        };
        let attempts = count(&mut self.failed, step);
        if !spent(attempts, &error) {
            rtk_env::log::retry(rtk_env::log::Step::Session, u64::from(attempts), &outcome);
            return SessionEnd::Lost(Some(outcome));
        }
        rtk_env::log::failure(rtk_env::log::Step::Session, &outcome);
        SessionEnd::StepHeld { step, outcome }
    }
}

/// Whether `error` is a fault of this endpoint's own storage or runtime, as against a fault of
/// the item it handles ([`receive::item_error`]), and of the connection, which fails with the
/// network and the broker, not with this endpoint, and which the client answers by reconnecting.
fn local_fault(error: &SdkError) -> bool {
    !receive::item_error(error) && !matches!(error, SdkError::Transport(_) | SdkError::Net(_))
}

/// Count a failed attempt at `key`, and return how many there have been.
fn count<K: Ord>(counts: &mut BTreeMap<K, u32>, key: K) -> u32 {
    let attempts = counts.entry(key).or_default();
    *attempts = attempts.saturating_add(1);
    *attempts
}

/// Whether the bound on failed attempts is spent: `attempts` have reached [`MAX_APPLY_ATTEMPTS`],
/// or the failure does not mend between tries (state that is corrupt or incompatible).
fn spent(attempts: u32, error: &SdkError) -> bool {
    attempts >= MAX_APPLY_ATTEMPTS || receive::permanent_fault(error)
}

/// The delays between attempts to reconnect (§10.1: exponential backoff with jitter): the delay
/// doubles from [`INITIAL_BACKOFF`] to [`MAX_BACKOFF`], and the wait for an attempt is a point in
/// the upper half of it, chosen by a draw of the endpoint's randomness, so that clients cut off
/// together do not reconnect in step.
struct Backoff(Duration);

impl Backoff {
    fn new() -> Self {
        Backoff(INITIAL_BACKOFF)
    }

    /// The wait for this attempt, after which the delay doubles. `draw` is uniform over `u64`: `0`
    /// waits half the delay, the largest draw nearly all of it. Without a draw (the endpoint's
    /// storage failed, and a retry must not wait for it) the wait is the whole delay.
    fn wait(&mut self, draw: Option<u64>) -> Duration {
        let delay = self.0;
        self.0 = (delay * 2).min(MAX_BACKOFF);
        let Some(draw) = draw else {
            return delay;
        };
        let half = delay / 2;
        // The share of the other half is draw / 2^64 of it, in whole nanoseconds below it.
        let share = ((delay - half).as_nanos() * u128::from(draw)) >> 64;
        half + Duration::from_nanos(u64::try_from(share).unwrap_or(u64::MAX))
    }
}

/// A draw of the endpoint's randomness for [`Backoff::wait`], if it can be had.
async fn jitter(endpoint: &Endpoint) -> Option<u64> {
    endpoint
        .run(|ctx| Ok(u64::from_be_bytes(ctx.random())))
        .await
        .ok()
}

async fn drive<C: Connector>(
    endpoint: Endpoint,
    mut connector: C,
    mut commands: Commands,
    flush: Arc<tokio::sync::Notify>,
    status: Arc<watch::Sender<ClientStatus>>,
    mut sending: bool,
    (native, space): (bool, Option<SpaceId>),
) {
    let required_proven = connector.required_proven().to_vec();
    let mut backoff = Backoff::new();
    let mut reconnects = 0u64;
    let mut attempts = ApplyAttempts::default();
    let mut sends = SendAttempts::default();
    let mut steps = StepAttempts::default();
    let mut report_later = BTreeMap::new();
    let mut kept_later = BTreeMap::new();
    // Whether the broker just refused a session authenticated with a journaled rotation's new
    // key: KT does not list it yet, so the next session uses the current key.
    let mut rotated_refused = false;
    let duplicate = ClientStatus::SessionHeld {
        step: SessionStep::Start,
        outcome: Outcome::DeviceDuplicate,
    };
    loop {
        if matches!(endpoint.duplicate_held().await, Ok(true)) {
            status.send_replace(duplicate);
            return;
        }
        status.send_replace(ClientStatus::Connecting);
        // A cancelled dial has no established session to retire. Never poll
        // the command queue here: a successful dial must see its queued work.
        let connected = if commands.queue.is_closed() {
            None
        } else {
            tokio::select! {
                biased;
                () = commands.stop.notified() => None,
                result = connector.connect() => Some(result),
            }
        };
        let Some(connected) = connected else {
            commands.queue.close();
            while let Some(command) = commands.queue.recv().await {
                command.offline();
            }
            status.send_replace(ClientStatus::Closed);
            return;
        };
        let end = match connected {
            Ok((transport, exporter)) => {
                let rotated = space.is_none()
                    && !rotated_refused
                    && endpoint.rotation_journaled().await.unwrap_or(false);
                let evidence_key = match space {
                    Some(id) => endpoint
                        .run(move |ctx| crate::succession::candidate(ctx.tx, id))
                        .await
                        .ok(),
                    None => Some(endpoint.inner.trust.broker),
                };
                // A new transport gets new correlations and cursors. The broker's
                // minimum waits still apply to the same reports (§15.2).
                let mut inflight = Inflight {
                    report_later,
                    kept_later,
                    ..Default::default()
                };
                let end = run_session(
                    &endpoint,
                    transport,
                    exporter,
                    &mut commands,
                    &status,
                    &mut inflight,
                    SessionMode {
                        space,
                        proof: BrokerProof {
                            required: &required_proven,
                            evidence: evidence_key.and_then(|key| {
                                connector
                                    .broker_evidence(&key)
                                    .map(|manifest| (key, manifest))
                            }),
                        },
                        native,
                        sending: &mut sending,
                        flush_asked: &flush,
                        attempts: &mut attempts,
                        sends: &mut sends,
                        steps: &mut steps,
                        rotated,
                    },
                )
                .await;
                report_later = inflight.report_later;
                kept_later = inflight.kept_later;
                rotated_refused = false;
                match end {
                    Ok(end) => end,
                    Err(SdkError::Outcome(Outcome::DeviceDuplicate))
                        if matches!(endpoint.duplicate_held().await, Ok(true)) =>
                    {
                        status.send_replace(duplicate);
                        return;
                    }
                    Err(error) => {
                        rotated_refused = rotated && error.outcome() == Outcome::NotAdmitted;
                        steps.ended(error)
                    }
                }
            }
            Err(error) => SessionEnd::Lost(Some(error.outcome())),
        };
        match end {
            SessionEnd::Duplicate if space.is_some() => {
                status.send_replace(ClientStatus::Disconnected(Some(Outcome::DeviceDuplicate)));
                return;
            }
            SessionEnd::Duplicate => {
                if let Err(error) = endpoint.hold_duplicate().await {
                    rtk_env::log::failure(rtk_env::log::Step::Session, &error.outcome());
                }
                status.send_replace(duplicate);
                return;
            }
            SessionEnd::Closed => {
                status.send_replace(ClientStatus::Closed);
                return;
            }
            SessionEnd::Held {
                space,
                seq,
                outcome,
            } => {
                status.send_replace(ClientStatus::DeliveryHeld {
                    space,
                    seq,
                    outcome,
                });
                return;
            }
            SessionEnd::SendHeld {
                space,
                entry,
                outcome,
            } => {
                status.send_replace(ClientStatus::SendHeld {
                    space,
                    entry,
                    outcome,
                });
                return;
            }
            SessionEnd::StepHeld { step, outcome } => {
                status.send_replace(ClientStatus::SessionHeld { step, outcome });
                return;
            }
            SessionEnd::Lost(outcome) => {
                reconnects += 1;
                rtk_env::log::retry(
                    rtk_env::log::Step::Session,
                    reconnects,
                    outcome.as_ref().unwrap_or(&Outcome::TargetUnavailable),
                );
                status.send_replace(ClientStatus::Disconnected(outcome));
            }
        }
        let wait = tokio::time::sleep(backoff.wait(jitter(&endpoint).await));
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _ = &mut wait => break,
                () = flush.notified() => { sending = true; }
                command = commands.recv() => match command {
                    None => {
                        status.send_replace(ClientStatus::Closed);
                        return;
                    }
                    Some(Command::Reconnect) => break,
                    Some(command) => command.offline(),
                },
            }
        }
    }
}

pub(crate) struct Session<T: FrameTransport> {
    transport: T,
    key: Arc<SigningKey>,
    pool: Arc<rtk_crypto::ComputePool>,
    session: SessionId,
    batch: u64,
    corr: u64,
}

impl<T: FrameTransport> Session<T> {
    pub(crate) fn corr(&mut self) -> u64 {
        self.corr = self.corr.wrapping_add(1).max(1);
        self.corr
    }

    /// Send frames as one session-signed batch.
    pub(crate) async fn send(&mut self, frames: Vec<Frame>) -> Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        self.batch = self.batch.saturating_add(1);
        let batch = FrameBatch {
            session: self.session,
            batch: self.batch,
            frames,
        };
        let key = self.key.clone();
        let frame = self
            .pool
            .submit(move || SessionBatch::wrap(&Signed::sign(batch, &key)?))?
            .await??;
        self.transport.send(frame).await?;
        Ok(())
    }
}

async fn recv_within<T: FrameTransport>(transport: &mut T, deadline: Duration) -> Result<Frame> {
    let frame = tokio::time::timeout(deadline, transport.recv())
        .await
        .map_err(|_| SdkError::Outcome(Outcome::TimedOut))??;
    if frame.is::<Refused>() {
        return Err(SdkError::Outcome(frame.open::<Refused>()?.outcome));
    }
    if frame.is::<Overloaded>() {
        return Err(SdkError::Outcome(Outcome::Overloaded));
    }
    if frame.is::<SessionClose>() {
        return Err(SdkError::Outcome(
            frame
                .open::<SessionClose>()?
                .reason
                .unwrap_or(Outcome::TargetUnavailable),
        ));
    }
    Ok(frame)
}

fn signature_binding() -> Result<rtk_types::CapabilityId> {
    caps::SIGNATURE_BINDING
        .parse()
        .map_err(|_| SdkError::Invalid("capability"))
}

/// A device-signed request to a domain of the broker. The session numbers it.
pub(crate) fn domain_frame<T>(
    ctx: &mut crate::endpoint::Ctx<'_>,
    cap: rtk_types::CapabilityId,
    op: String,
    request: T,
) -> Result<Frame>
where
    T: rtk_proto::Statement + serde::Serialize,
{
    if op.is_empty() || op.len() > 128 || op.starts_with("session.") {
        return Err(Outcome::Malformed.into());
    }
    if !rtk_links::endpoint::ends_serving(cap.as_str(), &op) {
        crate::withdrawal::require_usable(ctx.tx, [&cap])?;
    }
    let signed = Signed::sign(request, ctx.inner.keys().signing())?;
    let body = rtk_codec::to_vec(&signed)?;
    if body.len() > 1024 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    Ok(Frame {
        cap,
        op,
        corr: 0,
        body,
    })
}

/// Before subscribing, the only expected response is to this query.
async fn initial_answer<T: FrameTransport>(
    session: &mut Session<T>,
    mut query: Frame,
) -> Result<Frame> {
    let corr = session.corr();
    query.corr = corr;
    session.send(vec![query]).await?;
    let answer = recv_within(&mut session.transport, HANDSHAKE_DEADLINE).await?;
    if answer.corr != corr {
        return Err(Outcome::Malformed.into());
    }
    Ok(answer)
}

/// Read the authority feeds before this session asks for the messages that waited (§5.1), where
/// [`read_before_messages`](crate::secret_gate::read_before_messages) says so. A broker that
/// refuses them or does not answer in time holds up nothing: the session goes on with the feeds
/// this device has. Returns the other frames that came meanwhile.
async fn read_feeds<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
) -> Result<Vec<Frame>> {
    use crate::secret_gate::{FEED_ROUNDS, FeedRound, ask_feeds, take_feeds};
    let mut others = Vec::new();
    if !endpoint
        .run(crate::secret_gate::read_before_messages)
        .await?
    {
        return Ok(others);
    }
    let deadline = tokio::time::Instant::now() + FEEDS_DEADLINE;
    for _ in 0..FEED_ROUNDS {
        let (query, mut frame) = match ask_feeds(endpoint, None, None).await {
            Ok(asked) => asked,
            Err(error) if receive::item_error(&error) => return Ok(others),
            Err(error) => return Err(error),
        };
        let corr = session.corr();
        frame.corr = corr;
        session.send(vec![frame]).await?;
        let answer = loop {
            let Ok(frame) = tokio::time::timeout_at(deadline, session.transport.recv()).await
            else {
                rtk_env::log::failure(rtk_env::log::Step::Session, &Outcome::TimedOut);
                return Ok(others);
            };
            let frame = frame?;
            if frame.corr == corr {
                break frame;
            }
            let over = frame.is::<SessionClose>() || others.len() >= COMMAND_CAPACITY;
            others.push(frame);
            if over {
                return Ok(others);
            }
        };
        if answer.is::<Refused>() {
            let outcome = answer.open::<Refused>()?.outcome;
            rtk_env::log::failure(rtk_env::log::Step::Session, &outcome);
            return Ok(others);
        }
        match take_feeds(endpoint, None, None, query, &answer).await {
            Ok((FeedRound::Complete, _)) => return Ok(others),
            Ok(_) => {}
            Err(error) if receive::item_error(&error) => {
                rtk_env::log::failure(rtk_env::log::Step::Session, &error.outcome());
                return Ok(others);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(others)
}

/// The proof-of-possession handshake (§4.9), with the endpoint's installed identity and key,
/// or with the ones a journaled device-key rotation takes into use (`rotated`, §4.5). `appointed` is
/// for a server that serves one conversation and isn't this endpoint's home.
async fn handshake<T: FrameTransport>(
    endpoint: &Endpoint,
    mut transport: T,
    exporter: Option<[u8; 32]>,
    rotated: bool,
    appointed: bool,
    broker_key: rtk_crypto::VerifyingKey,
    proof: BrokerProof<'_>,
) -> Result<std::result::Result<Session<T>, SessionEnd>> {
    let (identity, keys) = if rotated {
        endpoint.rotated_identity().await?
    } else {
        (endpoint.identity().await?, endpoint.keys())
    };
    let (key, nonce) = endpoint
        .run(|ctx| {
            Ok((
                SigningKey::generate(&mut *ctx.rng, KeyClass::Session),
                ctx.random::<32>(),
            ))
        })
        .await?;
    let hello = ClientHello {
        device: endpoint.device(),
        session_key: key.verifying_key(),
        nonce,
        offer: CapabilityOffer {
            evidence_build: rtk_env::evidence_build(),
            ..CapabilityOffer::local(endpoint.offered_capabilities().await?)?
        },
    };
    let hello_at = rtk_env::log::Span::begin(rtk_env::log::Step::Challenge, None);
    transport.send(Frame::wrap(0, &hello)?).await?;
    let frame = recv_within(&mut transport, HANDSHAKE_DEADLINE).await?;
    let challenge: Signed<BrokerChallenge> = frame.open()?;
    let key_changes = challenge.statement.key_changes.clone();
    // The server replaced the key this endpoint knows it by. Only the signed changes it shows lead
    // to the new one; without them the check below refuses it as before.
    let broker_key =
        if !challenge.statement.key_changes.is_empty() && challenge.verify(&broker_key).is_err() {
            endpoint
                .follow_server_keys(broker_key, &challenge.statement.key_changes)
                .await?
        } else {
            broker_key
        };
    let (statement, transcript) = endpoint
        .pool
        .submit(move || -> Result<_> {
            let statement = challenge.verify(&broker_key).inspect_err(|error| {
                let expected = rtk_proto::BrokerId::from_key(&broker_key);
                let claimed = challenge.statement.broker;
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Challenge,
                    "broker challenge signature verification failed",
                    outcome = error.outcome(),
                    same_broker = expected == claimed,
                    development_detail = format!("expected {expected:?}, claimed {claimed:?}")
                );
            })?;
            statement.check(&hello).inspect_err(|error| {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Challenge,
                    "signed broker challenge does not match the hello or negotiated capabilities",
                    outcome = error.outcome(),
                    development_detail = format!(
                        "verified {:?}, claimed {:?}",
                        rtk_proto::BrokerId::from_key(&broker_key),
                        statement.broker
                    )
                );
            })?;
            Ok((
                statement.clone(),
                rtk_proto::transcript(&hello, &challenge)?,
            ))
        })?
        .await??;
    hello_at.finish(None);
    if broker_key == endpoint.inner.trust.broker && !key_changes.is_empty() {
        endpoint.keep_key_news(key_changes).await?;
    }
    // The broker builds its signed store.e1 offer from primary durability.
    // Selection alone could reflect a client-side withdrawal.
    endpoint.inner.async_only.store(
        !statement
            .offer
            .ids
            .iter()
            .any(|id| id.as_str() == rtk_types::capabilities::STORE_E1),
        std::sync::atomic::Ordering::Relaxed,
    );
    // Check the authenticated selection before signing it or sending credentials.
    // Evidence counts only for the server and the build it was made for.
    let evidence = proof
        .evidence
        .and_then(|(key, manifest)| (key == broker_key).then_some(manifest))
        .filter(|verified| statement.offer.evidence_build == Some(verified.manifest().build_hash));
    if !proof.required.is_empty()
        && let Err(error) = endpoint.require_mechanisms(proof.required.to_vec()).await
    {
        let outcome = error.outcome();
        if !matches!(outcome, Outcome::CapabilityWithdrawn { .. }) {
            return Err(error);
        }
        return Ok(Err(SessionEnd::StepHeld {
            step: SessionStep::Start,
            outcome,
        }));
    }
    for id in proof.required {
        if !statement.selection.contains(id)
            || rtk_labels::require_capability(id.as_str(), evidence).is_err()
        {
            return Ok(Err(SessionEnd::StepHeld {
                step: SessionStep::Start,
                outcome: Outcome::UnsupportedRequirement { id: id.clone() },
            }));
        }
    }
    endpoint
        .inner
        .observe_clock(&broker_key, statement.issued_at);
    let proof = SessionProof {
        device: endpoint.device(),
        session: statement.session,
        session_key: key.verifying_key(),
        transcript,
        tls_exporter: exporter,
        expires: endpoint.now().saturating_add(SESSION_LIFETIME),
    };
    let proof = endpoint
        .pool
        .submit(move || Signed::sign(proof, keys.signing()))?
        .await??;
    let home = if appointed {
        endpoint
            .run(|ctx| crate::secret_gate::last_directory(ctx))
            .await?
            .map(|home| rtk_codec::to_vec(&home))
            .transpose()?
    } else {
        None
    };
    let proof_at = rtk_env::log::Span::begin(rtk_env::log::Step::Proof, None);
    crate::https::prove(
        endpoint,
        &key,
        &statement,
        proof.statement.expires,
        &mut transport,
        Frame::wrap(
            0,
            &SessionProve {
                proof,
                certificate: identity.certificate,
                credential: identity.credential,
                authority: Some(rtk_codec::to_vec(&identity.authority)?),
                home,
            },
        )?,
    )
    .await?;
    // Only the authenticated broker's response to our device proof may
    // quarantine a new connection. An earlier refusal cannot retire a key.
    let ready: SessionReady = match recv_within(&mut transport, HANDSHAKE_DEADLINE).await {
        Err(SdkError::Outcome(Outcome::DeviceDuplicate)) => return Ok(Err(SessionEnd::Duplicate)),
        response => response?.open()?,
    };
    if ready.session != statement.session {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Proof,
            "broker accepted a different session than the one challenged",
            outcome = Outcome::SignatureInvalid
        );
        return Err(SdkError::Outcome(Outcome::SignatureInvalid));
    }
    proof_at.finish(None);
    // Only the home knows whom the organization put on probation (§13.3). An appointed server says
    // what it holds this endpoint to.
    if !appointed {
        endpoint.note_probation(ready.probationary).await?;
    }
    Ok(Ok(Session {
        transport,
        key: Arc::new(key),
        pool: endpoint.pool.clone(),
        session: statement.session,
        batch: 0,
        corr: 0,
    }))
}

// A session-owned request occupies its place until the first of an
// answer and expiry. Remove the correlation before retrying so a late
// answer cannot settle the replacement. Callers own their own timeouts.
struct Window<T>(BTreeMap<u64, (T, Timestamp)>);

impl<T> Default for Window<T> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<T> Window<T> {
    fn insert(&mut self, corr: u64, value: T, now: Timestamp) {
        self.0
            .insert(corr, (value, now.saturating_add(RESPONSE_LIMIT)));
    }

    fn remove(&mut self, corr: &u64) -> Option<T> {
        self.0.remove(corr).map(|(value, _)| value)
    }

    fn values(&self) -> impl Iterator<Item = &T> {
        self.0.values().map(|(value, _)| value)
    }

    fn expired(&mut self, now: Timestamp) -> Vec<T> {
        self.0
            .extract_if(.., |_, (_, until)| *until <= now)
            .map(|(_, (value, _))| value)
            .collect()
    }
}

/// Where a queued report is stored: its kind and key.
type ReportKey = (&'static str, Vec<u8>);

struct ControlReply {
    cursor: bool,
    reply: oneshot::Sender<Result<Frame>>,
}

// Each session owns its evidence. Losing or restarting one route
// neither certifies nor invalidates reads belonging to another route.
type Readers = BTreeMap<SpaceId, Vec<(std::sync::Weak<()>, Seq)>>;

#[derive(Default)]
pub(crate) struct AppliedReads(std::sync::Mutex<Readers>);

impl AppliedReads {
    fn lock(&self) -> std::sync::MutexGuard<'_, Readers> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn update(&self, session: &Arc<()>, space: SpaceId, joined: Option<Seq>) {
        let mut reads = self.lock();
        let owners = reads.entry(space).or_default();
        let owner = Arc::downgrade(session);
        owners.retain(|(live, _)| live.strong_count() != 0 && !live.ptr_eq(&owner));
        if let Some(joined) = joined {
            owners.push((owner, joined));
        }
        if owners.is_empty() {
            reads.remove(&space);
        }
    }

    pub fn contains(&self, space: &SpaceId, joined: Option<Seq>) -> bool {
        self.lock().get(space).is_some_and(|owners| {
            owners.iter().any(|(live, at)| {
                live.strong_count() != 0 && joined.is_none_or(|start| start == *at)
            })
        })
    }
}

/// Keep the longest outstanding wait, even when multiple answers for one
/// space arrive together. Never add a wire duration to a bounded instant.
struct ReportPause {
    start: tokio::time::Instant,
    wait: Duration,
}

impl ReportPause {
    fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            wait: Duration::ZERO,
        }
    }

    fn extend(&mut self, delay: Duration) {
        let now = tokio::time::Instant::now();
        self.wait = delay.max(self.wait.saturating_sub(now.duration_since(self.start)));
        self.start = now;
    }

    fn waiting(&self) -> bool {
        self.start.elapsed() < self.wait
    }
}

#[derive(Default)]
struct Inflight {
    route: Route,
    reader: Arc<()>,
    sends: BTreeMap<u64, Admission>,
    file_keys: Window<SpaceId>,
    merged: Window<u64>,
    rejoin_points: Window<(SpaceId, u64)>,
    /// The points already tried. Each waiting space has its turn before one is repeated.
    rejoin_tried: BTreeSet<(SpaceId, u64)>,
    sent_through: Option<SpaceId>,
    ids: BTreeSet<OutboxId>,
    evidence: BTreeMap<u64, oneshot::Sender<Result<AttemptAck>>>,
    // A cursor query receives a page of deliveries before its answer.
    control: BTreeMap<u64, ControlReply>,
    domains: BTreeMap<u64, oneshot::Sender<Result<Frame>>>,
    /// The pending quorum wakes this session asked about (§6.6).
    quorums: BTreeMap<u64, rtk_types::RequestId>,
    /// Release these in-flight IDs at the next maintenance tick. Their actual retry due
    /// times and attempt budgets are persisted by `transmission` (§10.1).
    retry: BTreeSet<OutboxId>,
    /// Spaces whose catch-up has not ended yet, and how far this device had read each.
    catching_up: BTreeMap<SpaceId, Seq>,
    /// Last durable admission when this session began reading each space.
    before_read: BTreeMap<SpaceId, u64>,
    /// The space each cursor read under way is about.
    reads: Window<SpaceId>,
    /// Spaces this session resumed, and where the stay in each began: one that was left and joined again is resumed anew.
    subscribed: BTreeMap<SpaceId, Seq>,
    /// The spaces each resume under way is about.
    resumes: Window<Vec<SpaceId>>,
    /// Start and length of the pause before each individual retry. Keeping them
    /// separate avoids overflowing an instant with a broker-supplied delay.
    resume_later: BTreeMap<SpaceId, (tokio::time::Instant, Duration, Backoff)>,
    /// Spaces already present before this connection's handshake. New locally-created native
    /// spaces wait for their publication acknowledgment before either resume or outbox send.
    initial_spaces: BTreeSet<SpaceId>,
    /// Whether the session sent its first resume.
    resumed: bool,
    /// The positions of each space still catching up that this device had passed and whose item
    /// came again. One that differs from what stood there stops the space.
    again: BTreeMap<SpaceId, BTreeSet<Seq>>,
    /// Where the last read of each space still catching up began.
    read_after: BTreeMap<SpaceId, Seq>,
    read_next: BTreeMap<SpaceId, Seq>,
    /// Spaces the broker could not read when last asked, as while their sequencer is away: when to
    /// ask again, and the delays between the tries.
    read_later: BTreeMap<SpaceId, (tokio::time::Instant, Duration, Backoff)>,
    /// Only a transport refusal calls for a new subscription alongside the retry.
    resubscribe: BTreeSet<SpaceId>,
    /// The reports under way, and for which space. Each space has those of one pass at a time.
    reports: Window<(Option<SpaceId>, Vec<ReportKey>)>,
    /// Spaces whose reports the broker did not take for now: when to send them again, and the delays
    /// between the tries.
    report_later: BTreeMap<Option<SpaceId>, (ReportPause, Backoff)>,
    /// Spaces whose kept reports are to be read next, and the last of them this device has.
    kept: BTreeMap<SpaceId, u64>,
    /// The space, and the last report this device had, of each such read under way.
    kept_reads: Window<(SpaceId, u64)>,
    /// Those the broker could not answer now, and when they are asked for again.
    kept_later: BTreeMap<SpaceId, ReportPause>,
    push: crate::push::Presented,
    /// The spaces this device is leaving, and when it last told their sequencer so.
    leaving: BTreeMap<SpaceId, tokio::time::Instant>,
}

impl Inflight {
    fn defer_kept(&mut self, space: SpaceId, taken: u64, minimum: Duration) {
        self.kept_later
            .entry(space)
            .or_insert_with(ReportPause::new)
            .extend(KEPT_RETRY.max(minimum));
        self.kept.insert(space, taken);
    }

    // A repair can find an acceptance. It does not renew the budget
    // of a send admitted on this session, even if it finds nothing.
    fn repair(&mut self, endpoint: &Endpoint, space: SpaceId, after: Seq) {
        self.catching_up.entry(space).or_insert(after);
        endpoint.inner.read_to_end.update(&self.reader, space, None);
        self.read_after.insert(space, after);
        self.read_next.insert(space, after);
    }

    /// The broker could not read `space`. Only that read is tried again, each time later: the
    /// session goes on for the others.
    fn unread(&mut self, space: SpaceId, draw: Option<u64>) {
        self.unread_for(space, draw, Duration::ZERO);
    }

    fn unread_for(&mut self, space: SpaceId, draw: Option<u64>, minimum: Duration) {
        let now = tokio::time::Instant::now();
        let (start, wait, delays) = self
            .read_later
            .entry(space)
            .or_insert_with(|| (now, Duration::ZERO, Backoff::new()));
        *start = now;
        *wait = delays.wait(draw).max(minimum);
    }

    fn resume_waiting(&self, space: &SpaceId) -> bool {
        self.resume_later
            .get(space)
            .is_some_and(|(start, wait, _)| start.elapsed() < *wait)
    }

    /// A partial refusal leaves each space due for an individual retry (§15.2).
    fn not_resumed(&mut self, spaces: Vec<SpaceId>, draw: Option<u64>, minimum: Duration) {
        let now = tokio::time::Instant::now();
        for space in spaces {
            self.subscribed.remove(&space);
            let (start, wait, delays) = self
                .resume_later
                .entry(space)
                .or_insert_with(|| (now, Duration::ZERO, Backoff::new()));
            *start = now;
            *wait = delays.wait(draw).max(minimum);
        }
    }

    /// The broker did not take the reports about `space` for now.
    fn not_reported(&mut self, space: Option<SpaceId>, draw: Option<u64>, minimum: Duration) {
        let (pause, delays) = self
            .report_later
            .entry(space)
            .or_insert_with(|| (ReportPause::new(), Backoff::new()));
        pause.extend(delays.wait(draw).max(minimum));
    }

    /// The spaces that no report is sent for now: earlier ones are not answered yet, or wait.
    fn unreported(&self) -> BTreeSet<Option<SpaceId>> {
        let later = self.report_later.iter();
        let later = later.filter(|(_, (pause, _))| pause.waiting());
        let sent = self.reports.values().map(|(space, _)| *space);
        later.map(|(space, _)| *space).chain(sent).collect()
    }

    /// Ask again for the spaces whose time has come. One already asked for is not due before its
    /// answer is.
    fn read_again(&mut self) {
        for (space, (start, wait, _)) in &self.read_later {
            if start.elapsed() >= *wait
                && !self.reads.values().any(|asked| asked == space)
                && let Some(after) = self.read_after.get(space)
            {
                self.read_next.entry(*space).or_insert(*after);
            }
        }
    }

    /// The item at a position of a space came and was taken in.
    fn came(&mut self, (space, seq): (SpaceId, Seq)) {
        if self
            .catching_up
            .get(&space)
            .is_some_and(|held| seq <= *held)
        {
            self.again.entry(space).or_default().insert(seq);
        }
    }

    /// Whether `frame` answers a request whose caller applies the answer itself.
    fn answers(&self, frame: &Frame) -> bool {
        self.control.contains_key(&frame.corr)
            || self.domains.contains_key(&frame.corr)
            || self.evidence.contains_key(&frame.corr)
    }
}

struct BrokerProof<'a> {
    required: &'a [CapabilityId],
    evidence: Option<(rtk_crypto::VerifyingKey, &'a rtk_labels::VerifiedManifest)>,
}

/// How a session runs, and the counts of failed attempts to apply items, to prepare queued
/// messages and to take the steps of a session that the driver keeps from one session to the next.
struct SessionMode<'a> {
    space: Option<SpaceId>,
    proof: BrokerProof<'a>,
    native: bool,
    /// Whether this session sends what the outbox holds.
    sending: &'a mut bool,
    /// Set when a caller asks the session to send what the outbox holds.
    flush_asked: &'a tokio::sync::Notify,
    attempts: &'a mut ApplyAttempts,
    sends: &'a mut SendAttempts,
    steps: &'a mut StepAttempts,
    /// Authenticate with a journaled rotation's new key and, once the broker accepts it, take
    /// that key into use.
    rotated: bool,
}

async fn run_session<T: FrameTransport>(
    endpoint: &Endpoint,
    transport: T,
    exporter: Option<[u8; 32]>,
    commands: &mut Commands,
    status: &watch::Sender<ClientStatus>,
    inflight: &mut Inflight,
    mode: SessionMode<'_>,
) -> Result<SessionEnd> {
    let SessionMode {
        space,
        proof,
        native,
        sending,
        flush_asked,
        attempts,
        sends,
        steps,
        rotated,
    } = mode;
    let mut route_change = endpoint.inner.route_change.subscribe();
    let (initial_spaces, route, broker_key, session) = steps
        .take(SessionStep::Start, async {
            let (spaces, route, broker) = endpoint
                .run(move |ctx| {
                    let (route, broker) = Route::load(ctx, space)?;
                    let spaces = space::all(ctx.tx)?
                        .into_iter()
                        .map(|r| r.space)
                        .collect::<BTreeSet<_>>();
                    Ok((spaces, route, broker))
                })
                .await?;
            Ok((
                spaces,
                route,
                broker,
                handshake(
                    endpoint,
                    transport,
                    exporter,
                    rotated,
                    space.is_some(),
                    broker,
                    proof,
                )
                .await?,
            ))
        })
        .await?;
    let mut session = match session {
        Ok(session) => session,
        Err(end) => return Ok(end),
    };
    if let Some(space) = space {
        // Compare the state as reopened, before adopting an appointment
        // advances the local counter. No scoped work is released until the
        // verified decision below actually pins this key.
        let pair = endpoint.pair_service(space).await?.is_some();
        let unpublished = pair
            && endpoint
                .run(move |ctx| {
                    let record = crate::space::load(ctx.tx, space)?;
                    Ok(record.joined_at == Seq(0)
                        && record.cursor == Seq(0)
                        && !ctx
                            .tx
                            .exists(crate::native_broker::PUBLISHED_SPACE, space.as_bytes())?)
                })
                .await?;
        let pending = crate::succession::pending(endpoint, space).await?;
        let adopting = pending.is_some();
        let compare_group = endpoint
            .run(move |ctx| {
                Ok(crate::succession::is_fresh_group(ctx.tx, space)?
                    || (adopting
                        && ctx
                            .tx
                            .any_with_prefix(crate::store::kind::AHEAD, space.as_bytes())?))
            })
            .await?;
        if !unpublished
            && (pair
                || compare_group
                || endpoint.startup_state() == crate::StartupState::Synchronizing)
        {
            let (nonce, query) = endpoint
                .run(move |ctx| {
                    let state = crate::recovery_evidence::one_space(ctx, space)?;
                    let nonce = ctx.random();
                    let challenge = crate::StartupChallenge {
                        nonce,
                        local: Signed::sign(state, ctx.inner.keys().signing())?,
                    };
                    let cap = caps::SIGNATURE_BINDING
                        .parse()
                        .map_err(|_| SdkError::Invalid("capability"))?;
                    Ok((
                        nonce,
                        domain_frame(ctx, cap, "endpoint.startup".into(), challenge)?,
                    ))
                })
                .await?;
            let reply = initial_answer(&mut session, query).await?;
            crate::succession::compare(
                endpoint,
                space,
                broker_key,
                nonce,
                rtk_codec::from_slice(&reply.body)?,
            )
            .await?;
        }
        if let Some(proposal) = pending {
            // It may have replaced the key that this device voted for.
            let successor = proposal.successor;
            let present = endpoint
                .run(move |ctx| crate::server_keys::newest(ctx.tx, successor))
                .await?;
            if present != broker_key {
                return Err(Outcome::Fenced.into());
            }
            let query = Frame {
                cap: caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Invalid("capability"))?,
                op: rtk_broker::succession::INSTALLED.into(),
                corr: 0,
                body: rtk_codec::to_vec(&space)?,
            };
            let reply = initial_answer(&mut session, query).await?;
            let (decision, installed) = rtk_codec::from_slice(&reply.body)?;
            endpoint
                .adopt_succession(proposal, decision, installed)
                .await?;
            route_change.borrow_and_update();
        }
        if endpoint.sequencer_key(space).await? != broker_key {
            return Err(Outcome::Fenced.into());
        }
        // Asked in every session, because a file can go missing later too.
        let query = Frame {
            cap: caps::SIGNATURE_BINDING
                .parse()
                .map_err(|_| SdkError::Invalid("capability"))?,
            op: rtk_broker::succession::FILES.into(),
            corr: 0,
            body: rtk_codec::to_vec(&space)?,
        };
        let reply = initial_answer(&mut session, query).await?;
        // Only a member is answered. Whoever is not one yet asks again in its next session.
        if reply.op == rtk_broker::succession::FILES {
            let lost = rtk_codec::from_slice(&reply.body)?;
            endpoint.note_lost_files(space, lost).await?;
        }
    }
    if rotated {
        endpoint.switch_device_key().await?;
    }
    *endpoint
        .inner
        .session_key
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::downgrade(&session.key);
    // Whatever was acknowledged or claimed between two sessions was not announced here.
    endpoint
        .run(|ctx| {
            crate::quorum::touch(ctx);
            Ok(())
        })
        .await?;
    let early = if *sending && space.is_none() {
        steps
            .take(SessionStep::Start, read_feeds(endpoint, &mut session))
            .await?
    } else {
        Vec::new()
    };
    // A space whose record is still short is reported once this session has read it.
    endpoint.inner.read_to_end.lock().retain(|_, owners| {
        owners.retain(|(live, _)| live.strong_count() != 0);
        !owners.is_empty()
    });
    status.send_replace(ClientStatus::Connected {
        session: session.session,
    });
    // A previous process may have stopped after persisting a refusal.
    // Retry only its local settlement, with the same failure bound.
    for id in endpoint
        .run(|ctx| crate::transmission::unsettled(ctx.tx))
        .await?
    {
        if let Err(error) = endpoint
            .run_changed(move |ctx| crate::transmission::settle_answer(ctx, id))
            .await
        {
            if let Some(end) = sends.unsettled(id, error)? {
                return Ok(end);
            }
        } else {
            sends.settled(id);
        }
    }
    inflight.route = route;
    inflight.initial_spaces = initial_spaces;
    let mut changes = endpoint.changes();
    // Whether this endpoint's state may hold something the session has not resumed, sent or
    // reported yet. Each pass over it costs several endpoint transactions, so an answer to a
    // request, which changes none of it, does not start one.
    let mut due = true;
    let mut last_pass = tokio::time::Instant::now();
    let mut maintenance_timer = Box::pin(tokio::time::sleep(MAINTENANCE_TICK));
    // A bounded window lets a second group enter the compute pool while
    // the first is opening. Commit in wire order, including notices and
    // page ends. No task is detached, and speculative jobs never write.
    const WINDOW: usize = 4;
    let mut incoming = FuturesOrdered::new();
    let mut preparing = BTreeSet::new();
    let mut admitted = 0;
    for frame in early {
        if let Some(end) =
            handle_frame(endpoint, inflight, status, attempts, sends, frame, None).await?
        {
            return Ok(end);
        }
    }
    loop {
        if route_change.has_changed().unwrap_or(true) {
            return Ok(SessionEnd::Lost(None));
        }
        if incoming.is_empty() {
            preparing.clear();
            admitted = 0;
        }
        if incoming.is_empty() && std::mem::take(&mut due) {
            last_pass = tokio::time::Instant::now();
            changes.mark_unchanged();
            inflight
                .push
                .present(
                    endpoint,
                    &mut session,
                    space.map(|_| rtk_proto::BrokerId::from_key(&broker_key)),
                )
                .await?;
            // Items past a long wait were dropped, and nobody sends them again unasked.
            for (space, after) in endpoint.run(|ctx| receive::short(ctx)).await? {
                if !inflight.route.serves(space) {
                    continue;
                }
                inflight.repair(endpoint, space, after);
            }
            // Spaces joined since the session started are resumed from their cursors too.
            if *sending {
                steps
                    .take(SessionStep::Resume, async {
                        resume(endpoint, &mut session, inflight, native).await?;
                        ask_to_leave(endpoint, &mut session, inflight).await
                    })
                    .await?;
            }
            if *sending
                && let Some(end) = flush(endpoint, &mut session, inflight, native, sends).await?
            {
                fail_evidence(inflight);
                return Ok(end);
            }
            due = steps
                .take(SessionStep::Reports, async {
                    let more =
                        flush_reports(endpoint, &mut session, inflight, native && *sending).await?;
                    read_quorums(endpoint, &mut session, inflight).await?;
                    Ok(more)
                })
                .await?;
        }
        let mut reads = Vec::new();
        for _ in 0..SEND_WINDOW {
            let Some((space, after)) = inflight.read_next.pop_first() else {
                break;
            };
            // A fresh resume or repair may also queue this cursor. read_again
            // will queue the latest read_after once its pause has elapsed.
            if inflight
                .read_later
                .get(&space)
                .is_some_and(|(start, wait, _)| start.elapsed() < *wait)
            {
                continue;
            }
            // What refused the read refused to stream the space, too, whoever asked for the reads.
            // Retry the read independently of a pause on the subscription.
            if inflight.resubscribe.remove(&space) && !inflight.resume_waiting(&space) {
                let cursors = vec![Cursor { space, after }];
                let corr = session.corr();
                inflight.resumes.insert(corr, vec![space], endpoint.now());
                reads.push(Frame::wrap(corr, &SessionResume { cursors })?);
            }
            let corr = session.corr();
            // A fresh resume or a dropped-item repair supersedes any
            // outstanding read of the earlier prefix.
            inflight.reads.0.retain(|_, (asked, _)| *asked != space);
            inflight.reads.insert(corr, space, endpoint.now());
            reads.push(Frame::wrap(
                corr,
                &CursorRead {
                    space,
                    after,
                    max: 256,
                },
            )?);
        }
        // What recipients reported while this device was away (§6.4, §9.2). The broker keeps it
        // until the next read says that it is stored here.
        // A completed cursor or burn can queue a space again during a
        // pause. Check at submission so no source can bypass the delay.
        let later = &inflight.kept_later;
        let available = SEND_WINDOW.saturating_sub(inflight.kept_reads.0.len());
        for (space, taken) in inflight
            .kept
            .extract_if(.., |space, _| !later.contains_key(space))
            .take(available)
        {
            let corr = session.corr();
            inflight
                .kept_reads
                .insert(corr, (space, taken), endpoint.now());
            let read = rtk_broker::wire::ReportsRead { space, taken };
            reads.push(Frame::wrap(corr, &read)?);
        }
        if !reads.is_empty() {
            session.send(reads).await?;
        }
        tokio::select! {
            _ = route_change.changed() => return Ok(SessionEnd::Lost(None)),
            frame = session.transport.recv(), if admitted < WINDOW => {
                admitted += 1;
                // Stage at most one item per group. Its successors require
                // the ratchet written at its commit point.
                let candidate = match &frame {
                    Ok(item) if item.is::<Deliver>() => item.open::<Deliver>().ok()
                        .filter(|d| inflight.route.serves(d.annotation.statement.space) && preparing.insert(d.annotation.statement.space)),
                    Err(_) => {
                        admitted = WINDOW;
                        None
                    }
                    _ => None,
                };
                incoming.push_back(async move {
                    let opening = match candidate {
                        Some(delivery) => endpoint.prepare_opening(&delivery).await,
                        None => None,
                    };
                    (frame, opening)
                });
            }
            Some((frame, opening)) = incoming.next(), if !incoming.is_empty() => {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => {
                        fail_evidence(inflight);
                        return Ok(SessionEnd::Lost(Some(error.outcome())));
                    }
                };
                due |= !inflight.answers(&frame);
                if let Some(end) =
                    handle_frame(endpoint, inflight, status, attempts, sends, frame, opening).await?
                {
                    fail_evidence(inflight);
                    return Ok(end);
                }
            }
            command = commands.recv() => match command {
                None => {
                    let _ = session.send(vec![Frame::wrap(0, &SessionClose { reason: None })?]).await;
                    fail_evidence(inflight);
                    return Ok(SessionEnd::Closed);
                }
                Some(Command::Reconnect) => {
                    let _ = session.send(vec![Frame::wrap(0, &SessionClose { reason: None })?]).await;
                    fail_evidence(inflight);
                    return Ok(SessionEnd::Lost(None));
                }
                Some(Command::Control { mut frame, reply }) => {
                    if !inflight.route.permits(&frame) {
                        let _ = reply.send(Err(Outcome::Fenced.into()));
                        continue;
                    }
                    inflight.control.retain(|_, waiting| !waiting.reply.is_closed());
                    if reply.is_closed() { continue; }
                    if let Err(error) = control_allowed(endpoint, &frame).await {
                        let _ = reply.send(Err(error));
                        continue;
                    }
                    if inflight.control.len() >= COMMAND_CAPACITY {
                        let _ = reply.send(Err(Outcome::Overloaded.into()));
                    } else {
                        frame.corr = session.corr();
                        inflight.control.insert(frame.corr, ControlReply { cursor: frame.is::<CursorRead>(), reply });
                        session.send(vec![frame]).await?;
                    }
                }
                Some(Command::Domain { mut frame, reply }) => {
                    if !inflight.route.permits(&frame) {
                        let _ = reply.send(Err(Outcome::Fenced.into()));
                        continue;
                    }
                    inflight.domains.retain(|_, waiting| !waiting.is_closed());
                    inflight.evidence.retain(|_, waiting| !waiting.is_closed());
                    if reply.is_closed() {
                        continue;
                    }
                    if inflight.domains.len() + inflight.evidence.len() >= EVIDENCE_WINDOW {
                        let _ = reply.send(Err(SdkError::Outcome(Outcome::Overloaded)));
                    } else {
                        frame.corr = session.corr();
                        inflight.domains.insert(frame.corr, reply);
                        session.send(vec![frame]).await?;
                    }
                }
                Some(Command::Evidence { space, event, approvals_through, reply }) => {
                    if !inflight.route.serves(space) {
                        let _ = reply.send(Err(Outcome::Fenced.into()));
                        continue;
                    }
                    // Withdrawn requests (their caller gave up) free their place first.
                    inflight.evidence.retain(|_, waiting| !waiting.is_closed());
                    let corr = session.corr();
                    if inflight.evidence.len() + inflight.domains.len() >= EVIDENCE_WINDOW {
                        let _ = reply.send(Err(SdkError::Outcome(Outcome::Overloaded)));
                    } else {
                        match Frame::wrap(corr, &AttemptAppend { space, event: *event, approvals_through }) {
                            Ok(frame) => {
                                inflight.evidence.insert(corr, reply);
                                session.send(vec![frame]).await?;
                            }
                            Err(error) => {
                                let _ = reply.send(Err(error.into()));
                            }
                        }
                    }
                }
            },
            () = flush_asked.notified() => {
                *sending = true;
                due = true;
            }
            _ = changes.changed() => due = true,
            _ = &mut maintenance_timer => {
                maintenance_timer = Box::pin(tokio::time::sleep(MAINTENANCE_TICK));
                endpoint.run(receive::retry_early).await?;
                let now = endpoint.now();
                for spaces in inflight.resumes.expired(now) {
                    inflight.not_resumed(spaces, jitter(endpoint).await, Duration::ZERO);
                }
                for (space, _) in inflight.reports.expired(now) {
                    // The signed receipts and denials remain in durable storage.
                    inflight.not_reported(space, jitter(endpoint).await, Duration::ZERO);
                }
                for (space, taken) in inflight.kept_reads.expired(now) {
                    inflight.defer_kept(space, taken, Duration::ZERO);
                }
                for space in inflight.reads.expired(now) {
                    inflight.resubscribe.insert(space);
                    inflight.unread(space, jitter(endpoint).await);
                }
                inflight.read_again();
                inflight.kept_later.retain(|_, pause| pause.waiting());
                inflight.evidence.retain(|_, waiting| !waiting.is_closed());
                inflight.control.retain(|_, waiting| !waiting.reply.is_closed());
                inflight.domains.retain(|_, waiting| !waiting.is_closed());
                let retry = std::mem::take(&mut inflight.retry);
                // What only time makes due, a retry after its delay included, is looked for
                // once a second.
                due |= !retry.is_empty() || last_pass.elapsed() >= IDLE_PASS;
                for id in retry {
                    inflight.ids.remove(&id);
                }
            }
        }
    }
}

/// Compare the whole current stay. A server can repeat the last item verbatim
/// after replacing earlier history. The session streams bounded pages and
/// receive::again compares signed annotations even for compacted and burned items.
fn read_from(joined_at: Seq) -> Seq {
    Seq(joined_at.0.saturating_sub(1))
}

/// Resume every operational space this session has not resumed yet.
async fn resume<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
    inflight: &mut Inflight,
    native: bool,
) -> Result<()> {
    let route = inflight.route.clone();
    let subscribed = inflight.subscribed.clone();
    let again: BTreeSet<SpaceId> = inflight.resume_later.keys().copied().collect();
    let later: BTreeSet<SpaceId> = again
        .iter()
        .copied()
        .filter(|space| inflight.resume_waiting(space))
        .collect();
    let initial_spaces = inflight.initial_spaces.clone();
    let mut cursors = endpoint
        .run(move |ctx| {
            rtk_env::failpoint!("client.resume")?;
            let mut cursors = Vec::new();
            let principal = ctx.principal()?;
            for record in space::all(ctx.tx)? {
                if !route.serves(record.space)
                    || (!crate::rejoin::external_pending(&record)
                        && !matches!(
                            record.state,
                            SpaceState::Active
                                | SpaceState::Contradicted
                                | SpaceState::Leaving
                                | SpaceState::Closed
                        ))
                    || subscribed.get(&record.space) == Some(&record.joined_at)
                    || later.contains(&record.space)
                    || !crate::sequencer::followed(ctx, record.space)?
                    || crate::secret_gate::feeds_first(ctx, record.space)?
                    || !crate::device_rotation::resumable(ctx, &record)?
                    || crate::native_broker::is_unpublished(ctx.tx, record.space)?
                {
                    continue;
                }
                if native
                    && record.policy.creator == principal
                    && (!initial_spaces.contains(&record.space)
                        || crate::pair_service::space(ctx.tx)? == Some(record.space))
                    && !ctx.tx.exists(
                        crate::native_broker::PUBLISHED_SPACE,
                        record.space.as_bytes(),
                    )?
                {
                    continue;
                }
                let mut after = read_from(record.joined_at);
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Session,
                    "checking the signed history of this stay",
                    space = record.space,
                    after,
                    through = record.cursor
                );
                // The successor cannot produce a historical signature anew.
                if let Some(last) = crate::succession::moves(ctx.tx, record.space)?.last() {
                    after = after.max(last.installed.statement.0.anchor.seq);
                }
                let partner = crate::sequencer::partner(ctx.tx, record.space)?.is_some();
                // A signed list of deletions can say how long the log is before the messages come.
                // Every end this read finds has to reach as far, before anything is sent.
                let held = match partner {
                    true => record.cursor,
                    false => record
                        .cursor
                        .max(crate::burn_sync::signed_length(ctx.tx, record.space)?),
                };
                // All that is asked together gets one answer, which would hide that a partner's broker
                // refused its space (§18.1).
                let alone = again.contains(&record.space) || partner;
                cursors.push((
                    Cursor {
                        space: record.space,
                        after,
                    },
                    (
                        held,
                        record.joined_at,
                        crate::transmission::generation(ctx.tx, record.space)?,
                    ),
                    alone,
                ));
            }
            Ok(cursors)
        })
        .await?;
    // One batch takes only so many frames. The others are still due at the next pass.
    let mut frames = 0;
    cursors.retain(|(_, _, alone)| {
        frames += usize::from(*alone);
        !alone || frames <= SEND_WINDOW
    });
    if cursors.is_empty() && inflight.resumed {
        return Ok(());
    }
    // The first one says that this session listens, also when it names nothing.
    let first = !std::mem::replace(&mut inflight.resumed, true);
    for (cursor, (held, joined_at, generation), _) in &cursors {
        // Retrying a silent subscription is still the same connection.
        // Only a new session may renew an exhausted transmission.
        inflight
            .before_read
            .entry(cursor.space)
            .or_insert(*generation);
        endpoint
            .inner
            .read_to_end
            .update(&inflight.reader, cursor.space, None);
        inflight.catching_up.insert(cursor.space, *held);
        inflight.subscribed.insert(cursor.space, *joined_at);
        inflight.read_after.insert(cursor.space, cursor.after);
        // Only the end of a read says that a space was caught up with, and nothing is sent there
        // before. Resuming alone streams what is missing and never says so.
        inflight.read_next.insert(cursor.space, cursor.after);
    }
    let (alone, together): (Vec<_>, Vec<_>) = cursors.into_iter().partition(|(_, _, alone)| *alone);
    let cursor = |(cursor, _, _)| cursor;
    let alone = alone.into_iter().map(cursor);
    let together: Vec<_> = together.into_iter().map(cursor).collect();
    let empty = (first && together.is_empty()).then(Vec::new);
    let groups = together
        .chunks(SessionResume::MAX_CURSORS)
        .map(<[Cursor]>::to_vec)
        .chain(empty)
        .chain(alone.map(|cursor| vec![cursor]));
    let mut frames = Vec::new();
    for cursors in groups {
        if frames.len() == SEND_WINDOW {
            session.send(std::mem::take(&mut frames)).await?;
        }
        let corr = session.corr();
        let spaces = cursors.iter().map(|cursor| cursor.space).collect();
        inflight.resumes.insert(corr, spaces, endpoint.now());
        frames.push(Frame::wrap(corr, &SessionResume { cursors })?);
    }
    session.send(frames).await
}

fn fail_evidence(inflight: &mut Inflight) {
    for (_, ControlReply { reply, .. }) in std::mem::take(&mut inflight.control) {
        let _ = reply.send(Err(Outcome::OutcomeUnknown { reason: None }.into()));
    }
    for (_, reply) in std::mem::take(&mut inflight.domains) {
        let _ = reply.send(Err(SdkError::Outcome(Outcome::OutcomeUnknown {
            reason: None,
        })));
    }
    for (_, reply) in std::mem::take(&mut inflight.evidence) {
        let _ = reply.send(Err(SdkError::Outcome(Outcome::JournalUnavailable)));
    }
}

/// Send prepared outbox entries not yet in flight, within the send window. A space still catching
/// up sends nothing yet: what it is about to read can change what may be sent. A message this
/// endpoint fails to prepare, or to put in a frame, ends the session until the bound on such
/// failures is spent, and then ends the client: that end is returned.
async fn flush<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
    inflight: &mut Inflight,
    native: bool,
    sends: &mut SendAttempts,
) -> Result<Option<SessionEnd>> {
    let (retired, ready, unqueued) = match endpoint
        .prepare_sends(
            SEND_WINDOW,
            inflight.sends.values().copied().collect(),
            outbox::Reading {
                subscribed: (native || inflight.route.scoped())
                    .then(|| inflight.subscribed.keys().copied().collect()),
                after: inflight.sent_through,
                applied: inflight
                    .subscribed
                    .iter()
                    .filter(|(space, _)| !inflight.catching_up.contains_key(*space))
                    .map(|(space, joined)| (*space, *joined))
                    .collect(),
                before_read: inflight.before_read.clone(),
                reserved: inflight.ids.clone(),
            },
        )
        .await
    {
        Ok(prepared) => prepared,
        Err(fault) => return sends.failed((fault.space, fault.entry), fault.error),
    };
    for (space, after) in retired.reread {
        inflight.repair(endpoint, space, after);
    }
    for id in retired.ids {
        inflight.sends.retain(|_, pending| pending.id != id);
        inflight.ids.remove(&id);
        inflight.retry.remove(&id);
    }
    let mut frames = Vec::new();
    inflight.file_keys.expired(endpoint.now());
    for space in retired.keys {
        if inflight.file_keys.values().count() >= SEND_WINDOW {
            break;
        }
        if inflight.file_keys.values().any(|s| *s == space) {
            continue;
        }
        let corr = session.corr();
        inflight.file_keys.insert(corr, space, endpoint.now());
        frames.push(Frame::wrap(
            corr,
            &rtk_broker::sequencer_key::KeyRequest { space },
        )?);
    }
    let admitted: Vec<_> = ready.iter().map(|(id, _)| *id).collect();
    for (admission, message) in ready {
        let id = admission.id;
        let space = message.header.statement.space;
        let corr = session.corr();
        match send_frame(endpoint, id, message, corr, native).await {
            Ok(frame) => frames.push(frame),
            Err(error) => {
                if let Err(fault) = endpoint
                    .run(move |ctx| {
                        for attempt in admitted {
                            if attempt.latest(ctx.tx)? {
                                crate::transmission::unadmit(ctx.tx, attempt.id, ctx.now)?;
                            }
                        }
                        Ok(())
                    })
                    .await
                {
                    return sends.failed((Some(space), Some(id)), fault);
                }
                return sends.failed((Some(space), Some(id)), error);
            }
        }
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Outbox,
            "submission admitted to transport batch",
            space
        );
        inflight.sends.insert(corr, admission);
        inflight.sent_through = Some(space);
        inflight.ids.insert(id);
    }
    session.send(frames).await?;
    // What a space's self-removes met is charged once the other spaces have sent: the pass
    // went on without them, and did not prepare everything it had to. While one of those is still
    // being read it has sent nothing, and a later pass meets the same again.
    if let Some(fault) = unqueued {
        if !inflight.catching_up.is_empty() {
            return Ok(None);
        }
        return sends.failed((fault.space, fault.entry), fault.error);
    }
    // Everything this pass had to prepare, it prepared and put in a frame.
    sends.prepared(&inflight.catching_up);
    Ok(None)
}

/// The frame that sends a prepared outbox entry.
async fn send_frame(
    endpoint: &Endpoint,
    id: OutboxId,
    message: rtk_proto::SendMessage,
    corr: u64,
    native: bool,
) -> Result<Frame> {
    if let Some(frame) =
        crate::space_management::self_remove_frame(endpoint, id, &message, corr).await?
    {
        Ok(frame)
    } else if native
        || message.header.statement.op_class == rtk_types::OpClass::Membership
        || (message.header.statement.kind == rtk_types::Kind::Request
            && message.header.statement.parent_request.is_some())
    {
        crate::native_broker::outbox_frame(endpoint, id, message, corr, native).await
    } else {
        Ok(Frame::wrap(corr, &message)?)
    }
}

/// How often a device that leaves a space tells its sequencer so, until it is out.
const LEAVE_REPEAT: Duration = Duration::from_secs(60);

/// Tell the sequencer of each space this device leaves that any member may take it out (§12.4). It
/// goes ahead of the request the members read, so that whoever answers that first is not refused.
/// Nothing waits for the answer: the request stands until this device is out, and repeating it
/// changes nothing.
async fn ask_to_leave<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
    inflight: &mut Inflight,
) -> Result<()> {
    let leaving = endpoint.run(crate::space_management::leaving_here).await?;
    inflight
        .leaving
        .retain(|space, told| leaving.contains_key(space) && told.elapsed() < LEAVE_REPEAT);
    let mut frames = Vec::new();
    for (space, read) in leaving {
        if !inflight.route.serves(space) {
            continue;
        }
        if let std::collections::btree_map::Entry::Vacant(untold) = inflight.leaving.entry(space) {
            untold.insert(tokio::time::Instant::now());
            let leave = rtk_broker::wire::SpaceLeave {
                space,
                read,
                refused: None,
            };
            frames.push(Frame::wrap(session.corr(), &leave)?);
        }
    }
    if !frames.is_empty() {
        session.send(frames).await?;
    }
    Ok(())
}

/// Ask how the pending quorum wakes stand when one of them may have been decided (§6.6).
async fn read_quorums<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
    inflight: &mut Inflight,
) -> Result<()> {
    if !endpoint.quorums_due() {
        return Ok(());
    }
    let mut frames = Vec::new();
    // Each is asked about anew, so an answer that never came is not waited for.
    inflight.quorums.clear();
    for watch in endpoint.run_changed(crate::quorum::due).await? {
        if !inflight.route.serves(watch.space) {
            continue;
        }
        let corr = session.corr();
        inflight.quorums.insert(corr, watch.id);
        frames.push(Frame::wrap(corr, &watch)?);
    }
    if !frames.is_empty() {
        session.send(frames).await?;
    }
    Ok(())
}

fn registration_op(route: &Route) -> &'static str {
    if route.space.is_some() {
        rtk_broker::endpoint_state::OBSERVE_SPACE
    } else {
        "endpoint.register"
    }
}

/// Report queued receipts and typed denials, each frame about one space, so that a space that can't be
/// reached keeps none about another. They stay in the store until the broker answers for them. A session
/// lost before that reports them again on the next one. Returns whether more may wait.
async fn flush_reports<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
    inflight: &mut Inflight,
    register: bool,
) -> Result<bool> {
    const PAGE: usize = 64;
    let busy = inflight.unreported();
    let route = inflight.route.clone();
    inflight.rejoin_points.expired(endpoint.now());
    let publish = register && inflight.rejoin_points.values().next().is_none();
    let tried = inflight.rejoin_tried.clone();
    inflight.merged.expired(endpoint.now());
    let register = register && inflight.merged.values().next().is_none();
    let ((receipts, denials), pending, point) = endpoint
        .run(move |ctx| {
            let reports = crate::dispatch::pending_reports(ctx.tx, PAGE, |space| {
                !busy.contains(&space) && space.map_or(route.space.is_none(), |id| route.serves(id))
            })?;
            let mut pending = None;
            if register && let Some(state) = crate::recovery_evidence::pending(ctx, &route)? {
                let cap = caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Invalid("capability"))?;
                let op = registration_op(&route);
                pending = Some((state.generation, domain_frame(ctx, cap, op.into(), state)?));
            }
            let point = if publish {
                crate::rejoin::publication(ctx, &route, &tried)?
            } else {
                None
            };
            Ok((reports, pending, point))
        })
        .await?;
    if receipts.is_empty() && denials.is_empty() && pending.is_none() && point.is_none() {
        return Ok(false);
    }
    let more = receipts.len() == PAGE || denials.len() == PAGE;
    let mut by_space: BTreeMap<_, (Vec<ReportKey>, Vec<_>)> = BTreeMap::new();
    for (key, receipt) in receipts {
        let of = by_space.entry(crate::dispatch::receipt_space(&receipt));
        let (keys, receipts) = of.or_default();
        keys.push((kind::RECEIPT_OUT, key));
        receipts.push(receipt);
    }
    let mut frames = Vec::new();
    if let Some((space, epoch, mut frame)) = point {
        frame.corr = session.corr();
        if !inflight.rejoin_tried.insert((space, epoch)) {
            // Each had its turn.
            inflight.rejoin_tried = [(space, epoch)].into();
        }
        inflight
            .rejoin_points
            .insert(frame.corr, (space, epoch), endpoint.now());
        frames.push(frame);
    }
    if let Some((generation, mut frame)) = pending {
        frame.corr = session.corr();
        inflight
            .merged
            .insert(frame.corr, generation, endpoint.now());
        frames.push(frame);
    }
    for (space, (keys, receipts)) in by_space {
        let corr = session.corr();
        frames.push(Frame::wrap(corr, &Receipts { receipts })?);
        inflight.reports.insert(corr, (space, keys), endpoint.now());
    }
    for (key, denial) in denials {
        let corr = session.corr();
        frames.push(Frame::wrap(corr, &denial)?);
        let about = (Some(denial.message.space), vec![(kind::DENIAL_OUT, key)]);
        inflight.reports.insert(corr, about, endpoint.now());
    }
    session.send(frames).await?;
    Ok(more)
}

/// The broker's minimum pause on a resume, report or cursor read (§15.2).
fn retry_minimum(frame: &Frame) -> Result<Duration> {
    if frame.is::<Overloaded>() {
        let delay = frame.open::<Overloaded>()?.retry_after;
        Ok(Duration::from_millis(delay.as_millis()))
    } else {
        Ok(Duration::ZERO)
    }
}

/// Whether the broker may take a report later that it answered with `outcome`: it was busy, had trouble of
/// its own or could not reach the space. Any other refusal is about the report, and is final.
fn report_waits(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Overloaded
            | Outcome::TargetUnavailable
            | Outcome::JournalUnavailable
            | Outcome::Fenced
            | Outcome::Failed
            | Outcome::TimedOut
            | Outcome::OutcomeUnknown { .. }
    )
}

/// The broker has answered for these reports.
async fn reported(endpoint: &Endpoint, keys: Vec<ReportKey>) -> Result<()> {
    endpoint
        .run(move |ctx| {
            for (kind, key) in &keys {
                ctx.tx.delete(kind, key)?;
            }
            Ok(())
        })
        .await
}

async fn handle_frame(
    endpoint: &Endpoint,
    inflight: &mut Inflight,
    status: &watch::Sender<ClientStatus>,
    attempts: &mut ApplyAttempts,
    sends: &mut SendAttempts,
    frame: Frame,
    opening: Option<crate::opening::Opening>,
) -> Result<Option<SessionEnd>> {
    if let Some((space, epoch)) = inflight.rejoin_points.remove(&frame.corr) {
        if frame.op == rtk_broker::endpoint_state::REJOIN_POINT
            && rtk_codec::from_slice::<()>(&frame.body).is_ok()
        {
            endpoint
                .run(move |ctx| crate::rejoin::published(ctx.tx, space, epoch))
                .await?;
            inflight.rejoin_tried.remove(&(space, epoch));
        } else {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Reception,
                "public rejoin checkpoint was not acknowledged",
                space,
                epoch
            );
            inflight
                .rejoin_points
                .insert(frame.corr, (space, epoch), endpoint.now());
        }
        return Ok(None);
    }
    if let Some(generation) = inflight.merged.remove(&frame.corr) {
        let route = inflight.route.clone();
        let op = registration_op(&route);
        if frame.op == op && rtk_codec::from_slice::<()>(&frame.body).is_ok() {
            endpoint
                .run(move |ctx| crate::recovery_evidence::registered(ctx, &route, generation))
                .await?;
        } else {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Reception,
                "broker did not acknowledge received commits, retaining registration for retry",
                generation
            );
            inflight
                .merged
                .insert(frame.corr, generation, endpoint.now());
        }
        return Ok(None);
    }
    if let Some(space) = inflight.file_keys.remove(&frame.corr) {
        if frame.is::<rtk_broker::wire::Accepted>() {
            let reply = frame.open::<rtk_broker::wire::Accepted>()?;
            let signed = rtk_codec::from_slice(&reply.data.ok_or(Outcome::PolicyInputStale)?)?;
            endpoint.install_file_key(space, signed).await?;
        } else {
            // Keep the send queued and throttle retries until the window expires.
            inflight.file_keys.insert(frame.corr, space, endpoint.now());
        }
        return Ok(None);
    }
    // The broker correlates every item of a cursor page. Apply the
    // deliveries here and return only the final answer to the requester.
    let delivery = frame.is::<Deliver>() || frame.is::<rtk_proto::JoinedDelivery>();
    let item = delivery
        || frame.is::<rtk_broker::wire::NoticeDeliver>()
        || frame.is::<rtk_broker::wire::WelcomeDeliver>();
    let page = item
        && inflight
            .control
            .get(&frame.corr)
            .is_some_and(|reply| reply.cursor);
    if !page
        && let Some(reply) = inflight
            .control
            .remove(&frame.corr)
            .map(|control| control.reply)
            .or_else(|| inflight.domains.remove(&frame.corr))
    {
        let result = if frame.is::<Refused>() {
            Err(SdkError::Outcome(frame.open::<Refused>()?.outcome))
        } else if frame.is::<Overloaded>() {
            Err(SdkError::Outcome(Outcome::Overloaded))
        } else {
            Ok(frame)
        };
        let _ = reply.send(result);
        return Ok(None);
    }
    if inflight.push.answers(frame.corr) {
        let answer = if frame.is::<Refused>() {
            Err(frame.open::<Refused>()?.outcome)
        } else if frame.is::<Overloaded>() {
            Err(Outcome::Overloaded)
        } else {
            Ok(())
        };
        inflight.push.answered(endpoint, answer).await?;
        return Ok(None);
    }
    if frame.is::<rtk_broker::wire::NoticeDeliver>() {
        use rtk_broker::wire::{Notice, NoticeDeliver};
        let (at, result) = match frame.open::<NoticeDeliver>() {
            Ok(notice) => {
                inflight.route.check(notice.annotation.statement.space)?;
                let at = (
                    notice.annotation.statement.space,
                    notice.annotation.statement.seq,
                );
                // The burn and sender's signed report commit together. Read it even if the
                // sender stayed online through expiry, racing an earlier empty report page.
                if matches!(notice.notice, Notice::Burn(_)) {
                    inflight.kept.entry(at.0).or_insert(0);
                }
                (at, endpoint.apply_initial_broker_notice(notice).await)
            }
            Err(error @ rtk_proto::ProtoError::Codec(rtk_codec::Error::UnknownVariant(_))) => {
                let annotation = NoticeDeliver::unknown_position(&frame).ok_or(error)?;
                inflight.route.check(annotation.statement.space)?;
                let at = (annotation.statement.space, annotation.statement.seq);
                let item = receive::Sequenced::UnknownNotice {
                    annotation,
                    frame: Box::new(frame),
                };
                let result = endpoint
                    .run_changed(move |ctx| receive::take(ctx, item).map(drop))
                    .await;
                (at, result)
            }
            Err(error) => return Err(error.into()),
        };
        match result {
            Ok(()) => {
                attempts.applied(at);
                inflight.came(at);
            }
            Err(error) => return attempts.failed(at, error),
        }
    } else if frame.is::<rtk_broker::wire::WelcomeDeliver>() {
        // The commit this device joined with. What it needs to join comes to it another way; here
        // it only says that the position still holds that commit.
        let welcome: rtk_broker::wire::WelcomeDeliver = frame.open()?;
        inflight.route.check(welcome.annotation.statement.space)?;
        let at = (
            welcome.annotation.statement.space,
            welcome.annotation.statement.seq,
        );
        if inflight.catching_up.contains_key(&at.0) {
            match endpoint
                .run_changed(move |ctx| receive::again(ctx, &welcome.annotation))
                .await
            {
                Ok(()) => inflight.came(at),
                Err(error) if !receive::item_error(&error) => return attempts.failed(at, error),
                Err(error) => {
                    rtk_env::log::failure(rtk_env::log::Step::Delivery, &error.outcome());
                }
            }
        }
    } else if delivery {
        let (deliver, join) = if frame.is::<rtk_proto::JoinedDelivery>() {
            let joined: rtk_proto::JoinedDelivery = frame.open()?;
            (joined.delivery, Some(joined.join))
        } else {
            (frame.open::<Deliver>()?, None)
        };
        inflight.route.check(deliver.annotation.statement.space)?;
        let at = (
            deliver.annotation.statement.space,
            deliver.annotation.statement.seq,
        );
        // Receipts and denials were queued with the item; the session sends them.
        match endpoint.apply_delivery(deliver, opening, join).await {
            Ok(_) => {
                attempts.applied(at);
                inflight.came(at);
            }
            Err(SdkError::Outcome(Outcome::NotFound)) => {}
            // The endpoint's own storage or runtime failed and its transaction rolled back: the
            // item was not applied, and this session never sends it again, so every later item
            // would wait behind the gap. End the session like a failed notice or acceptance
            // does: the next one resumes from the cursor, and the broker delivers it again, until
            // the bound on attempts is spent.
            Err(error) if !receive::item_error(&error) => return attempts.failed(at, error),
            Err(error) => {
                rtk_env::log::failure(rtk_env::log::Step::Delivery, &error.outcome());
            }
        }
    } else if frame.is::<SendAccepted>() {
        let accepted: SendAccepted = frame.open()?;
        if let Some(admission) = inflight.sends.remove(&frame.corr) {
            let id = admission.id;
            let space = accepted.annotation.statement.space;
            inflight.route.check(space)?;
            endpoint
                .run(move |ctx| {
                    accepted
                        .receipt
                        .verify(&crate::sequencer::key(ctx, space)?)?;
                    Ok(())
                })
                .await?;
            let (annotation, wake) = (accepted.annotation, accepted.wake);
            let at = (annotation.statement.space, annotation.statement.seq);
            let taken = match endpoint
                .run_changed(move |ctx| {
                    outbox::note_wake(ctx.tx, id, wake)?;
                    receive::take(ctx, receive::Sequenced::Accepted { id, annotation })
                })
                .await
            {
                Ok(taken) => {
                    attempts.applied(at);
                    taken
                }
                Err(error) => return attempts.failed(at, error),
            };
            match taken {
                receive::Taken::Applied(_) => {
                    inflight.ids.remove(&id);
                }
                // Sequenced past a gap: applied once the earlier items arrive, not resent.
                receive::Taken::Held => {}
                receive::Taken::Already => {
                    inflight.ids.remove(&id);
                }
            }
        }
    } else if frame.is::<Refused>() || frame.is::<Overloaded>() {
        let outcome = if frame.is::<Overloaded>() {
            Outcome::Overloaded
        } else {
            frame.open::<Refused>()?.outcome
        };
        if let Some(admission) = inflight.sends.remove(&frame.corr) {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Outbox,
                "broker refused submission",
                space = admission.space(),
                outcome
            );
            let id = admission.id;
            if matches!(outcome, Outcome::OutcomeUnknown { reason: None }) {
                inflight.ids.remove(&id);
                if let Some((space, after)) =
                    endpoint.run(move |ctx| admission.reconcile(ctx)).await?
                {
                    inflight.repair(endpoint, space, after);
                }
                return Ok(None);
            }
            let wait = if frame.is::<Overloaded>() {
                frame.open::<Overloaded>()?.retry_after
            } else {
                DurationMs::ZERO
            };
            let closed = outcome == Outcome::BrokerRecordRegressed;
            let refused = refuse(endpoint, admission, outcome, wait).await;
            if closed
                && refused.is_ok()
                && let Some(loss) = endpoint
                    .run_changed(move |ctx| crate::contradiction::told(ctx, admission.space()))
                    .await?
            {
                publish_regression(status, admission.space(), loss);
            }
            match refused {
                Ok(true) => {
                    inflight.ids.remove(&id);
                    sends.settled(id);
                }
                // Keep the ID reserved until maintenance consumes the retry. Otherwise
                // that tick can release a new transmission still awaiting its reply.
                Ok(false) => {
                    inflight.retry.insert(id);
                }
                Err(error) => return sends.unsettled(id, error),
            }
        } else if let Some(reply) = inflight.evidence.remove(&frame.corr) {
            let _ = reply.send(Err(SdkError::Outcome(outcome)));
        } else if let Some(spaces) = inflight.resumes.remove(&frame.corr) {
            // Where the broker does not know this device, a read says so, and what follows from it.
            if outcome != Outcome::NotFound && !spaces.is_empty() {
                rtk_env::log::failure(rtk_env::log::Step::Session, &outcome);
                let draw = jitter(endpoint).await;
                inflight.not_resumed(spaces, draw, retry_minimum(&frame)?);
            }
        } else if let Some(space) = inflight.reads.remove(&frame.corr) {
            if outcome != Outcome::NotFound {
                rtk_env::log::failure(rtk_env::log::Step::Session, &outcome);
                let draw = jitter(endpoint).await;
                inflight.resubscribe.insert(space);
                inflight.unread_for(space, draw, retry_minimum(&frame)?);
                return Ok(None);
            }
            // The last authorized page can end with our own removal.
            // A continuation past that point is not authorized. Ask from
            // the applied prefix while the admission ahead of it waits.
            let record = endpoint.run(move |ctx| space::find(ctx.tx, space)).await?;
            let departed = record
                .as_ref()
                .is_none_or(|r| matches!(r.state, SpaceState::Removed | SpaceState::Rejoining));
            if !departed
                && let Some(record) = record
                && inflight
                    .read_after
                    .get(&space)
                    .is_some_and(|after| *after > record.cursor)
            {
                inflight.read_after.insert(space, record.cursor);
                inflight.unread(space, jitter(endpoint).await);
                return Ok(None);
            }
            inflight.read_later.remove(&space);
            let held = inflight.catching_up.remove(&space);
            inflight.read_after.remove(&space);
            inflight.again.remove(&space);
            if !departed && let Some(held) = held {
                report_regression(endpoint, status, space, held, Seq(0)).await?;
            }
        } else if let Some((space, keys)) = inflight.reports.remove(&frame.corr) {
            if report_waits(&outcome) {
                rtk_env::log::failure(rtk_env::log::Step::Delivery, &outcome);
                let draw = jitter(endpoint).await;
                inflight.not_reported(space, draw, retry_minimum(&frame)?);
            } else {
                reported(endpoint, keys).await?;
            }
        } else if let Some((space, taken)) = inflight.kept_reads.remove(&frame.corr) {
            // A space this device is no member of any more has nothing left for it, and an older
            // broker keeps nothing.
            if report_waits(&outcome) {
                inflight.defer_kept(space, taken, retry_minimum(&frame)?);
            }
        } else if let Some(id) = inflight.quorums.remove(&frame.corr) {
            endpoint
                .run_changed(move |ctx| crate::quorum::refused(ctx, id, outcome))
                .await?;
        }
    } else if frame.is::<rtk_broker::wire::Accepted>() {
        for space in inflight.resumes.remove(&frame.corr).unwrap_or_default() {
            inflight.resume_later.remove(&space);
        }
        if let Some((space, keys)) = inflight.reports.remove(&frame.corr) {
            // A sibling denial can be accepted while the receipts still wait.
            if inflight
                .report_later
                .get(&space)
                .is_some_and(|(pause, _)| !pause.waiting())
            {
                inflight.report_later.remove(&space);
            }
            reported(endpoint, keys).await?;
        }
    } else if frame.is::<AttemptAck>() {
        let ack: AttemptAck = frame.open()?;
        if let Some(reply) = inflight.evidence.remove(&frame.corr) {
            let _ = reply.send(Ok(ack));
        }
    } else if frame.is::<CursorEnd>() {
        let end: CursorEnd = frame.open()?;
        let space = end.space;
        inflight.route.check(space)?;
        // An unrelated (or already timed-out) caller can also read this
        // space. Its last page says nothing about the session's own read.
        let Some(asked) = inflight.reads.remove(&frame.corr) else {
            return Ok(None);
        };
        if asked != space {
            return Err(Outcome::Malformed.into());
        }
        let Some(held) = inflight.catching_up.get(&space).copied() else {
            inflight.read_later.remove(&space);
            inflight.read_after.remove(&space);
            return Ok(None);
        };
        // A page boundary is not where the space stands: it is read until the broker answers the same
        // cursor. Only then does what was written offline leave, because a consent or a right that
        // ended meanwhile may stand on the last page, and only then is the broker's record judged.
        if inflight
            .read_after
            .get(&space)
            .is_some_and(|after| end.through > *after)
        {
            inflight.read_after.insert(space, end.through);
            inflight.read_next.insert(space, end.through);
            return Ok(None);
        }
        let (lost, record) = endpoint
            .run(move |ctx| {
                Ok((
                    crate::contradiction::lost_from(ctx.tx, space)?,
                    space::find(ctx.tx, space)?,
                ))
            })
            .await?;
        if lost.is_none()
            && end.through >= held
            && let Some(record) = &record
            && (record.is_followed() || record.state == SpaceState::Leaving)
            && (record.cursor < end.through
                || inflight
                    .read_after
                    .get(&space)
                    .is_some_and(|after| *after > end.through))
        {
            // A waiting admission holds the prefix. A header-only item,
            // denial or proven burn advances it in receive::apply. Never
            // skip an unexplained hole. Re-read from the applied position
            // with backoff in case a missing delivery must be fetched again.
            inflight.read_after.insert(space, record.cursor);
            inflight.unread(space, jitter(endpoint).await);
            return Ok(None);
        }
        inflight.read_later.remove(&space);
        inflight.read_after.remove(&space);
        inflight.catching_up.remove(&space);
        if record.is_none_or(|record| {
            matches!(record.state, SpaceState::Removed | SpaceState::Rejoining)
                && !crate::rejoin::external_pending(&record)
        }) {
            inflight.again.remove(&space);
            return Ok(None);
        }
        // By now this device holds every message of its own that a report can be about.
        inflight.kept.entry(space).or_insert(0);
        let again = inflight.again.remove(&space).unwrap_or_default();
        if end.through < held {
            report_regression(endpoint, status, space, held, end.through).await?;
        } else if let Some(broker) = lost {
            let recovered = endpoint
                .run_changed(move |ctx| crate::contradiction::recovered(ctx, space, &again))
                .await?;
            if recovered {
                // A new session reads what came after, and sends what was held.
                return Ok(Some(SessionEnd::Lost(None)));
            }
            // As long as before, and not whole: the loss stands as it was found.
            report_regression(endpoint, status, space, held, Seq(broker)).await?;
        } else {
            endpoint.inner.read_to_end.update(
                &inflight.reader,
                space,
                inflight.subscribed.get(&space).copied(),
            );
        }
        if endpoint
            .run(move |ctx| crate::burn_sync::read_to_end(ctx, space))
            .await?
        {
            endpoint.notify();
        }
    } else if frame.is::<Receipts>() {
        let receipts: Receipts = frame.open()?;
        take_reports(endpoint, &inflight.route, receipts, Vec::new(), None).await?;
    } else if frame.is::<rtk_broker::wire::KeptReports>() {
        let page: rtk_broker::wire::KeptReports = frame.open()?;
        let Some((space, taken)) = inflight.kept_reads.remove(&frame.corr) else {
            return Ok(None);
        };
        if page.space != space || page.lost_through.is_some_and(|lost| lost > page.through) {
            return Err(Outcome::Malformed.into());
        }
        let more = !page.reports.is_empty() && page.through > taken;
        let (mut receipts, mut denials) = (Vec::new(), Vec::new());
        for report in page.reports {
            match report {
                rtk_broker::wire::Report::Receipt(receipt) => receipts.push(receipt),
                rtk_broker::wire::Report::Denial(denial) if denial.message.space == space => {
                    denials.push(denial);
                }
                rtk_broker::wire::Report::Denial(_) => {}
            }
        }
        // An older primary can reuse report numbers. Never suppress an
        // explicit eviction because an earlier connection reached that number.
        let gap = page.lost_through.map(|lost| (space, lost));
        take_reports(
            endpoint,
            &inflight.route,
            Receipts { receipts },
            denials,
            gap,
        )
        .await?;
        if more {
            inflight.kept.insert(space, page.through);
        }
    } else if frame.is::<rtk_broker::quorum::QuorumState>() {
        let state: rtk_broker::quorum::QuorumState = frame.open()?;
        inflight.route.check(state.space)?;
        endpoint
            .run_changed(move |ctx| crate::quorum::settle(ctx, state))
            .await?;
    } else if frame.is::<Denial>() {
        let denial: Denial = frame.open()?;
        inflight.route.check(denial.message.space)?;
        let none = Receipts {
            receipts: Vec::new(),
        };
        take_reports(endpoint, &inflight.route, none, vec![denial], None).await?;
    } else if frame.is::<SessionClose>() {
        let close: SessionClose = frame.open()?;
        return Ok(Some(match close.reason {
            Some(Outcome::DeviceDuplicate) => SessionEnd::Duplicate,
            reason => SessionEnd::Lost(reason),
        }));
    }
    Ok(None)
}

pub(crate) const REPORT_GAP: &str = "reports-missing-through";
const ACTIVATION_OVERLOAD: &str = "activation-overload";

/// Take in what recipients reported of this device's messages, as it comes or from what the broker
/// kept. Taking the same again changes nothing.
async fn take_reports(
    endpoint: &Endpoint,
    route: &Route,
    receipts: Receipts,
    denials: Vec<Denial>,
    gap: Option<(SpaceId, u64)>,
) -> Result<()> {
    for receipt in &receipts.receipts {
        if let Some(space) = crate::dispatch::receipt_space(receipt) {
            route.check(space)?;
        } else if route.space.is_some() {
            return Err(Outcome::Fenced.into());
        }
    }
    if receipts.receipts.is_empty() && denials.is_empty() && gap.is_none() {
        return Ok(());
    }
    endpoint.quorum_receipts(&receipts).await?;
    endpoint
        .run_changed(move |ctx| {
            if let Some((space, lost)) = gap {
                ctx.tx.put(REPORT_GAP, space.as_bytes(), &lost)?;
            }
            for denial in denials {
                // Slot pressure is historical, never a refusal or the outcome of a request.
                // Replaying it must not overwrite a refusal from this or another recipient.
                if denial.outcome == Outcome::Overloaded {
                    ctx.tx.put(
                        ACTIVATION_OVERLOAD,
                        &rtk_codec::to_vec(&denial.message)?,
                        &(),
                    )?;
                    continue;
                }
                // A late individual refusal cannot undo the broker's final pool decision.
                if crate::client::denial(ctx, denial.message)? == Some(Outcome::NoWillingExecutor) {
                    continue;
                }
                ctx.tx.put(
                    kind::DENIAL,
                    &crate::store::seq_key(denial.message.space, denial.message.seq),
                    &denial,
                )?;
            }
            crate::activation::receive_receipts(ctx, receipts.receipts)
        })
        .await
}

/// The broker's record is older than this endpoint's own state (§4.6, §19). Unless its human took
/// that loss already, the endpoint stops E2/E3 work before anyone is told.
async fn report_regression(
    endpoint: &Endpoint,
    status: &watch::Sender<ClientStatus>,
    space: SpaceId,
    held: Seq,
    broker: Seq,
) -> Result<()> {
    let of = crate::Regression {
        space: Some(space),
        held: held.0,
        broker: broker.0,
    };
    if let Some(loss) = endpoint
        .run_changed(move |ctx| crate::contradiction::regressed(ctx, of))
        .await?
    {
        rtk_env::log::failure(rtk_env::log::Step::Session, &Outcome::BrokerRecordRegressed);
        publish_regression(status, space, loss);
    }
    Ok(())
}

pub(crate) fn publish_regression(
    status: &watch::Sender<ClientStatus>,
    space: SpaceId,
    loss: crate::Regression,
) {
    status.send_if_modified(|current| {
        if !current.in_session() {
            return false;
        }
        *current = ClientStatus::BrokerRegressed {
            space,
            held: Seq(loss.held),
            broker: Seq(loss.broker),
        };
        true
    });
}

/// Act on the broker's refusal of a message. Whether the refusal was recorded: the message is
/// failed, or gone, and will not be sent again. A message that goes again was not settled.
async fn refuse(
    endpoint: &Endpoint,
    admission: Admission,
    outcome: Outcome,
    wait: DurationMs,
) -> Result<bool> {
    let id = admission.id;
    let retry = endpoint
        .run(move |ctx| crate::transmission::answer(ctx, admission, outcome, wait))
        .await?;
    if retry {
        return Ok(false);
    }
    endpoint
        .run_changed(move |ctx| crate::transmission::settle_answer(ctx, id))
        .await
}

impl Endpoint {
    pub(crate) fn set_regressed(&self, regressed: bool) {
        self.inner
            .regressed
            .store(regressed, std::sync::atomic::Ordering::Release);
    }

    /// Whether a broker this endpoint talks to was found regressed (`broker-record-regressed`).
    pub fn broker_regressed(&self) -> bool {
        self.inner
            .regressed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// A recipient reported activation pressure on this wake (§15.2). The accepted
    /// message stays queued. Wait a second before checking progress or sending more.
    /// This records an event, not the current availability of any particular agent.
    pub async fn activation_overload(
        &self,
        message: rtk_types::MessageRef,
    ) -> Result<Option<Overloaded>> {
        self.run(move |ctx| {
            Ok(ctx
                .tx
                .exists(ACTIVATION_OVERLOAD, &rtk_codec::to_vec(&message)?)?
                .then_some(Overloaded {
                    retry_after: rtk_types::DurationMs::from_secs(1),
                }))
        })
        .await
    }

    /// The typed denial a recipient returned for one of this endpoint's messages.
    /// It carries no signature: that a recipient returned it is the broker's word.
    pub async fn denial(&self, message: rtk_types::MessageRef) -> Result<Option<Outcome>> {
        self.run(move |ctx| denial(ctx, message)).await
    }

    /// Test support: refuse `message` with `outcome`, whatever this device knows of it, as a careless
    /// recipient would.
    #[cfg(feature = "test-support")]
    pub async fn refuse(&self, message: rtk_types::MessageRef, outcome: Outcome) -> Result<()> {
        self.run_changed(move |ctx| crate::receive::queue_denial(ctx.tx, message, outcome))
            .await
    }
}

/// The typed denial a recipient returned for this endpoint's `message`, as [`crate::request::became`]
/// reads it where that is a request.
pub(crate) fn denial(
    ctx: &crate::endpoint::Ctx<'_>,
    message: rtk_types::MessageRef,
) -> Result<Option<Outcome>> {
    let key = crate::store::seq_key(message.space, message.seq);
    let Some(Denial { outcome, .. }) = ctx.tx.get(kind::DENIAL, &key)? else {
        return Ok(None);
    };
    let asked = match crate::receive::message(ctx.tx, message.space, message.seq)? {
        Some(sent) => {
            let request = sent.header.statement.request_id;
            crate::request::load(ctx.tx, message.space, request)?
        }
        None => None,
    };
    Ok(Some(match asked.filter(|held| held.message() == message) {
        Some(held) => crate::request::became(&held, outcome),
        None => outcome,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wait for every attempt lies in the upper half of its exponential delay, whatever the
    /// draw; the extreme draws reach the ends of that half, and the cap holds. A fixed schedule
    /// ignores the draw and waits the whole delay.
    #[test]
    fn a_draw_picks_a_wait_in_the_upper_half_of_the_exponential_delay() {
        let (mut low, mut middle, mut high, mut fixed) = (
            Backoff::new(),
            Backoff::new(),
            Backoff::new(),
            Backoff::new(),
        );
        let mut delay = INITIAL_BACKOFF;
        for step in 0..12 {
            let waits = [
                low.wait(Some(0)),
                middle.wait(Some(1 << 63)),
                high.wait(Some(u64::MAX)),
                fixed.wait(None),
            ];
            // Half the delay, three quarters of it, the last nanosecond short of all of it.
            assert_eq!(waits[0], delay / 2, "step {step}");
            assert_eq!(waits[1], delay / 2 + delay / 4, "step {step}");
            assert_eq!(waits[2], delay - Duration::from_nanos(1), "step {step}");
            assert_eq!(waits[3], delay, "step {step}");
            delay = (delay * 2).min(MAX_BACKOFF);
        }
        // The cap is reached and kept: no wait is longer, and the delay stops doubling.
        assert_eq!(delay, MAX_BACKOFF);
        assert_eq!(low.wait(Some(0)), MAX_BACKOFF / 2);
        assert!(high.wait(Some(u64::MAX)) < MAX_BACKOFF);
        assert_eq!(fixed.wait(None), MAX_BACKOFF);
    }

    /// The bound on failed preparations is per message: failures of one message accumulate across
    /// sessions until it is spent (a pass that prepared and sent everything starts the count
    /// again), a different message counts on its own, and a fault no retry mends spends it at once.
    #[test]
    fn failed_preparations_are_counted_for_each_message_until_a_pass_succeeds() {
        let storage = || SdkError::Store(rtk_store::StoreError::Backend("medium".into()));
        let space = Some(SpaceId::from_bytes([1; 16]));
        let blame = |entry: u8| (space, Some(OutboxId([entry; 16])));
        let mut sends = SendAttempts::default();
        // One message fails in session after session; the others are not charged for it.
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(sends.failed(blame(1), storage()).is_err());
            assert!(sends.failed(blame(2), storage()).is_err());
            // Both are one failure short of the bound, whichever was charged first.
        }
        match sends.failed(blame(1), storage()).unwrap() {
            Some(SessionEnd::SendHeld {
                space: held_space,
                entry,
                outcome,
            }) => {
                assert_eq!((held_space, entry), blame(1));
                assert_eq!(outcome, Outcome::Failed);
            }
            _ => panic!("the bound is spent"),
        }
        // A pass that went through starts the count again.
        sends.prepared(&BTreeMap::new());
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(sends.failed(blame(1), storage()).is_err());
        }
        // A failure that is not about one message or one space is bounded too.
        let outbox = (None, None);
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(sends.failed(outbox, storage()).is_err());
        }
        assert!(matches!(
            sends.failed(outbox, storage()).unwrap(),
            Some(SessionEnd::SendHeld {
                space: None,
                entry: None,
                ..
            })
        ));
        // Corrupt state does not mend: the first failure holds.
        let corrupt = SdkError::Store(rtk_store::StoreError::Invalid("does not decode".into()));
        assert!(matches!(
            SendAttempts::default().failed(blame(3), corrupt).unwrap(),
            Some(SessionEnd::SendHeld { .. })
        ));
    }

    /// Failures to record the broker's refusal of a message are counted for each message across
    /// sessions, and a pass that prepares everything does not mend them: the message is sent and
    /// refused again in every session, and the preparation of it works each time. Only recording
    /// the refusal starts the count over.
    #[test]
    fn failed_settlements_are_counted_for_each_message_until_one_is_recorded() {
        let storage = || SdkError::Store(rtk_store::StoreError::Backend("medium".into()));
        let (first, second) = (OutboxId([1; 16]), OutboxId([2; 16]));
        let mut sends = SendAttempts::default();
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(sends.unsettled(first, storage()).is_err());
            // Every session prepares again what it sends again.
            sends.prepared(&BTreeMap::new());
        }
        // The other message is not charged for it, and a recorded refusal starts its own count
        // over.
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(sends.unsettled(second, storage()).is_err());
        }
        sends.settled(second);
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(sends.unsettled(second, storage()).is_err());
        }
        match sends.unsettled(first, storage()).unwrap() {
            Some(SessionEnd::SendHeld {
                space: None,
                entry: Some(held),
                outcome,
            }) => {
                assert_eq!(held, first);
                assert_eq!(outcome, Outcome::Failed);
            }
            _ => panic!("the bound is spent"),
        }
        // Corrupt state does not mend: the first failure holds.
        let corrupt = SdkError::Store(rtk_store::StoreError::Invalid("does not decode".into()));
        assert!(matches!(
            SendAttempts::default().unsettled(first, corrupt).unwrap(),
            Some(SessionEnd::SendHeld { .. })
        ));
    }

    /// Take `step`, which fails with `error`, and end the session on it.
    async fn failing(steps: &mut StepAttempts, step: SessionStep, error: SdkError) -> SessionEnd {
        let failed = steps
            .take(step, async { Err::<(), _>(error) })
            .await
            .unwrap_err();
        steps.ended(failed)
    }

    /// Take `step`, which works.
    async fn working(steps: &mut StepAttempts, step: SessionStep) {
        steps.take(step, async { Ok(()) }).await.unwrap();
    }

    /// The bound on failed steps is per step: failures of one accumulate across sessions until it
    /// works again (which starts its count over, and no other step's), a failure of the
    /// connection or of the broker, or one outside every step, is not counted, and a fault no
    /// retry mends spends the bound at once.
    #[tokio::test]
    async fn failed_steps_are_counted_for_each_step_until_it_completes() {
        let storage = || SdkError::Store(rtk_store::StoreError::Backend("medium".into()));
        let lost = |end: SessionEnd| matches!(end, SessionEnd::Lost(Some(Outcome::Failed)));
        let mut steps = StepAttempts::default();
        // One step fails in session after session; steps that work in between do not mend it.
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(lost(
                failing(&mut steps, SessionStep::Resume, storage()).await
            ));
            working(&mut steps, SessionStep::Start).await;
            working(&mut steps, SessionStep::Reports).await;
        }
        match failing(&mut steps, SessionStep::Resume, storage()).await {
            SessionEnd::StepHeld { step, outcome } => {
                assert_eq!(step, SessionStep::Resume);
                assert_eq!(outcome, Outcome::Failed);
            }
            _ => panic!("the bound is spent"),
        }
        // A step that works again starts its own count over, and only its own.
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(lost(
                failing(&mut steps, SessionStep::Reports, storage()).await
            ));
        }
        working(&mut steps, SessionStep::Resume).await;
        assert!(matches!(
            failing(&mut steps, SessionStep::Reports, storage()).await,
            SessionEnd::StepHeld {
                step: SessionStep::Reports,
                ..
            }
        ));
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(lost(
                failing(&mut steps, SessionStep::Resume, storage()).await
            ));
        }
        // A lost connection, a refusal by the broker, an endpoint not yet admitted, and a fault
        // outside every step are not the endpoint's storage failing a step: never counted.
        let mut steps = StepAttempts::default();
        for _ in 0..3 * MAX_APPLY_ATTEMPTS {
            let faults = [
                SdkError::Transport(rtk_proto::TransportError::Closed),
                SdkError::Outcome(Outcome::NotAdmitted),
                SdkError::Outcome(Outcome::TimedOut),
            ];
            for fault in faults {
                let outcome = fault.outcome();
                assert!(matches!(
                    failing(&mut steps, SessionStep::Start, fault).await,
                    SessionEnd::Lost(Some(got)) if got == outcome
                ));
            }
            // The step it was in does not stay charged for what happens after it.
            assert!(lost(steps.ended(storage())));
        }
        for _ in 1..MAX_APPLY_ATTEMPTS {
            assert!(lost(
                failing(&mut steps, SessionStep::Start, storage()).await
            ));
        }
        assert!(matches!(
            failing(&mut steps, SessionStep::Start, storage()).await,
            SessionEnd::StepHeld {
                step: SessionStep::Start,
                ..
            }
        ));
        // Corrupt state does not mend: the first failure holds.
        let corrupt = SdkError::Store(rtk_store::StoreError::Invalid("does not decode".into()));
        assert!(matches!(
            failing(&mut StepAttempts::default(), SessionStep::Reports, corrupt).await,
            SessionEnd::StepHeld {
                step: SessionStep::Reports,
                ..
            }
        ));
    }

    /// Draws spread the waits: distinct draws give distinct waits, in the order of the draws.
    #[test]
    fn distinct_draws_give_distinct_waits_in_order() {
        let waits: Vec<Duration> = [0, 1 << 40, 1 << 50, 1 << 62, 1 << 63, u64::MAX]
            .into_iter()
            .map(|draw| {
                let mut backoff = Backoff(Duration::from_millis(800));
                backoff.wait(Some(draw))
            })
            .collect();
        assert!(waits.windows(2).all(|pair| pair[0] < pair[1]), "{waits:?}");
    }
}
