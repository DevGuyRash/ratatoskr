//! The broker client (§4.9, §5): one owned driver task runs one session at a time over any
//! [`FrameTransport`], and reconnects with bounded backoff when the session is lost.
//!
//! A session starts with proof of possession: the device certifies a fresh session key over
//! the transcript of its hello and the broker's signed challenge (which carries both capability
//! offers and the selection), binding the TLS exporter on native direct TLS. From then on every
//! frame this device sends travels in a [`FrameBatch`] signed with the session key, carried as
//! one [`SessionBatch`] frame. The session resumes every space from its cursor (burn feed first
//! is the broker's catch-up order), flushes the outbox with the entries' stable idempotency
//! keys, and feeds every delivery through the validation pipeline.
//!
//! An endpoint that finds a space's sequence at the broker behind what it already holds reports
//! `broker-record-regressed`, holds its outbox (no authority action is resent blindly) and
//! starts no E2/E3 work through this broker until the regression is resolved (§4.6, §19).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::Duration;

use rtk_crypto::{KeyClass, SigningKey};
use rtk_proto::{
    AttemptAck, AttemptAppend, BrokerChallenge, BurnRequest, CapabilityOffer, Card,
    CardAvailability, ClientHello, Cursor, CursorEnd, CursorRead, Deliver, Denial, EgressSummary,
    EvidenceEvent, Frame, FrameBatch, FrameTransport, Overloaded, Receipts, Refused, SendAccepted,
    SessionClose, SessionId, SessionProof, SessionProve, SessionReady, SessionResume, Signed, caps,
};
use rtk_types::{ConfidentialityLabel, DurationMs, HasOutcome, Outcome, Seq, SpaceId, WakeTier};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::endpoint::Endpoint;
use crate::error::{Result, SdkError};
use crate::outbox::{self, EntryState, OutboxId, OutboxStatus};
use crate::receive;
use crate::space::{self, SpaceState};
use crate::store::kind;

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
    /// Connect.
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
    /// `broker-record-regressed`. The outbox is held and no E2/E3 work starts.
    BrokerRegressed {
        /// The space.
        space: SpaceId,
        /// The highest sequence this endpoint holds.
        held: Seq,
        /// The broker's sequence.
        broker: Seq,
    },
    /// Closed by its owner.
    Closed,
}

enum Command {
    Flush,
    Domain {
        frame: Frame,
        reply: oneshot::Sender<Result<Frame>>,
    },
    Evidence {
        space: SpaceId,
        event: Box<EvidenceEvent>,
        reply: oneshot::Sender<Result<AttemptAck>>,
    },
    Control {
        frame: Frame,
        reply: oneshot::Sender<Result<Frame>>,
    },
    Close,
}

/// The broker client: a handle on one owned driver task. Dropping it aborts the task.
pub struct BrokerClient {
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<ClientStatus>,
    pub(crate) endpoint: Endpoint,
    native: bool,
    tasks: JoinSet<()>,
}

const COMMAND_CAPACITY: usize = 64;
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
const SEND_WINDOW: usize = 32;
const SESSION_LIFETIME: DurationMs = DurationMs::from_hours(1);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
const MAINTENANCE_TICK: Duration = Duration::from_millis(100);
/// Execution-evidence appends awaiting the broker's acknowledgment at once, at most: past it an
/// append is refused with `overloaded` until acknowledgments arrive (§10.3).
const EVIDENCE_WINDOW: usize = 64;
/// How long an evidence append waits for its acknowledgment before it is answered
/// `journal-unavailable`. The append may still land: its stable deduplication key makes a
/// retry recognize it (§19).
const EVIDENCE_ACK_DEADLINE: Duration = Duration::from_secs(30);

impl BrokerClient {
    /// Fetch a nonce-bound authority snapshot from the live native broker, then apply its
    /// signature and monotonic-head checks through the SDK's existing feed evaluator.
    pub async fn refresh_authority(&self) -> Result<()> {
        self.synchronize_burns().await?;
        crate::secret_gate::refresh_authority(&self.endpoint, self).await
    }
    /// Send a device-signed domain request inside the authenticated session. The domain
    /// owns its wire types and verifies the returned statement. No automatic retry occurs:
    /// after an ambiguous disconnect a caller must use its domain's idempotency contract.
    /// Requests and pending responses share the bounded evidence window.
    pub async fn domain_request<T>(
        &self,
        cap: rtk_types::CapabilityId,
        op: String,
        request: T,
    ) -> Result<Frame>
    where
        T: rtk_proto::Statement + serde::Serialize + Send + 'static,
    {
        if op.is_empty() || op.len() > 128 || op.starts_with("session.") {
            return Err(Outcome::Malformed.into());
        }
        let body = self
            .endpoint
            .run(move |ctx| {
                let signed = Signed::sign(request, ctx.inner.keys.signing())?;
                let bytes = rtk_codec::to_vec(&signed)?;
                if bytes.len() > 1024 * 1024 {
                    return Err(Outcome::Malformed.into());
                }
                Ok(bytes)
            })
            .await?;
        let (reply, response) = oneshot::channel();
        self.commands
            .try_send(Command::Domain {
                frame: Frame {
                    cap,
                    op,
                    corr: 0,
                    body,
                },
                reply,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => SdkError::Outcome(Outcome::Overloaded),
                mpsc::error::TrySendError::Closed(_) => {
                    SdkError::Outcome(Outcome::TargetUnavailable)
                }
            })?;
        tokio::time::timeout(EVIDENCE_ACK_DEADLINE, response)
            .await
            .map_err(|_| SdkError::Outcome(Outcome::TimedOut))?
            .map_err(|_| SdkError::Outcome(Outcome::OutcomeUnknown { reason: None }))?
    }

    /// Start the driver for `endpoint` over connections from `connector`.
    pub fn start<C: Connector>(endpoint: Endpoint, connector: C) -> BrokerClient {
        Self::start_sending(endpoint, connector, true, false)
    }

    /// Establish the authenticated control channel before publishing initial space records.
    /// The outbox and cursor resume are held until `flush`, including across reconnects.
    pub fn start_bootstrap<C: Connector>(endpoint: Endpoint, connector: C) -> BrokerClient {
        Self::start_sending(endpoint, connector, false, true)
    }

    /// Start the standalone gateway's native membership binding.
    #[cfg(feature = "gateway")]
    pub fn start_gateway<C: Connector>(endpoint: Endpoint, connector: C) -> BrokerClient {
        Self::start_sending(endpoint, connector, true, true)
    }

    fn start_sending<C: Connector>(
        endpoint: Endpoint,
        connector: C,
        sending: bool,
        native: bool,
    ) -> BrokerClient {
        let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
        let (status_tx, status) = watch::channel(ClientStatus::Connecting);
        let mut tasks = JoinSet::new();
        tasks.spawn(drive(
            endpoint.clone(),
            connector,
            receiver,
            status_tx,
            sending,
            native,
        ));
        BrokerClient {
            commands,
            status,
            endpoint,
            native,
            tasks,
        }
    }

    /// A receiver of status changes.
    pub fn status(&self) -> watch::Receiver<ClientStatus> {
        self.status.clone()
    }

    /// Compare the freshly reopened endpoint against the authenticated broker before allowing
    /// MLS state to advance. This read never overwrites the broker's high-water mark.
    pub async fn synchronize_endpoint(&self) -> Result<crate::StartupState> {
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
            .synchronize_startup(rtk_codec::from_slice(&frame.body)?, Vec::new())
            .await
    }

    /// Publish a device's current monotonic state after initial space publication.
    pub async fn register_endpoint_state(&self) -> Result<()> {
        let state = self.endpoint.device_state().await?;
        let frame = self
            .domain_request(
                caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Invalid("capability"))?,
                "endpoint.register".into(),
                state.statement,
            )
            .await?;
        rtk_codec::from_slice(&frame.body).map_err(SdkError::from)
    }

    /// Wait until a session is established.
    pub async fn connected(&self, timeout: Duration) -> Result<()> {
        let mut status = self.status.clone();
        tokio::time::timeout(timeout, async {
            loop {
                if matches!(*status.borrow_and_update(), ClientStatus::Connected { .. }) {
                    return Ok(());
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
        let _ = self.commands.try_send(Command::Flush);
    }

    /// Wait until an outbox entry is accepted (or fails with a typed refusal).
    pub async fn wait_accepted(&self, id: OutboxId, timeout: Duration) -> Result<Seq> {
        let mut changes = self.endpoint.changes();
        self.flush();
        tokio::time::timeout(timeout, async {
            loop {
                match self.endpoint.outbox_status(id).await? {
                    OutboxStatus::Accepted { seq } => return Ok(seq),
                    OutboxStatus::Failed(outcome) => return Err(SdkError::Outcome(outcome)),
                    OutboxStatus::Queued => {}
                }
                let _ = tokio::time::timeout(Duration::from_millis(200), changes.changed()).await;
                self.flush();
            }
        })
        .await
        .map_err(|_| SdkError::Outcome(Outcome::DurablyQueued))?
    }

    /// Append an execution-evidence event to the broker's journal and wait for its durable
    /// acknowledgment (§10.3). Without a session the answer is `journal-unavailable`.
    pub async fn append_evidence(
        &self,
        space: SpaceId,
        event: EvidenceEvent,
    ) -> Result<AttemptAck> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(Command::Evidence {
                space,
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
        if !matches!(*self.status.borrow(), ClientStatus::Connected { .. }) {
            return Err(Outcome::TargetUnavailable.into());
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
        let authorization = rtk_proto::BurnAuthorization::Explicit(request.clone()).digest()?;
        let ack: rtk_broker::wire::AuthorityAck = self
            .request(
                &rtk_broker::wire::BurnSubmit { request },
                Duration::from_secs(10),
            )
            .await?;
        let endpoint = self.endpoint.clone();
        let annotation = tokio::time::timeout(Duration::from_secs(10), async move {
            loop {
                let found = endpoint
                    .run(move |ctx| {
                        if let Some(notice) = ctx.tx.get::<rtk_broker::wire::NoticeDeliver>(
                            "native-burn-notice",
                            &crate::store::seq_key(target.space, target.seq),
                        )? && let rtk_broker::wire::Notice::Burn(burn) = &notice.notice
                            && burn.space == target.space
                            && burn.seq == target.seq
                            && (ack.deduplicated || burn.authorization_ref == authorization)
                        {
                            return Ok(Some(notice.annotation));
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

    /// Publish the caller's display name as a signed principal directory card. The broker owns
    /// the listing journal; retrying the same version and card is idempotent.
    pub async fn publish_display_name(
        &self,
        display_name: String,
    ) -> Result<rtk_broker::wire::CardAck> {
        if display_name.trim().is_empty()
            || display_name.len() > 256
            || display_name.chars().any(char::is_control)
        {
            return Err(Outcome::Malformed.into());
        }
        let card = self
            .endpoint
            .run(move |ctx| {
                let identity = ctx.identity()?;
                let principal = identity.credential.statement.principal_id;
                let previous: Option<Signed<Card>> =
                    ctx.tx.get(kind::SINGLETON, b"principal-card")?;
                if let Some(previous) = &previous
                    && previous.statement.name == display_name
                {
                    return Ok(previous.clone());
                }
                let version = previous
                    .as_ref()
                    .map_or(0, |card| card.statement.version)
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                let card = Card {
                    subject: rtk_proto::CardSubject::Principal(principal),
                    version,
                    name: display_name,
                    description: "Ratatoskr native endpoint".into(),
                    capabilities: Vec::new(),
                    accepted_operations: Vec::new(),
                    join_mode: None,
                    admission_key: None,
                    label: ConfidentialityLabel::Sealed,
                    label_history: "initial publication".into(),
                    owner: principal,
                    egress: EgressSummary::default(),
                    availability: Some(CardAvailability {
                        accepts_introductions: false,
                        wake_tier: WakeTier::A,
                    }),
                    gateway: None,
                    handle: None,
                    issued_at: ctx.now,
                };
                let signed = Signed::sign(card, ctx.inner.keys.signing())?;
                ctx.tx.put(kind::SINGLETON, b"principal-card", &signed)?;
                Ok(signed)
            })
            .await?;
        self.request(
            &rtk_broker::wire::CardPublish { card },
            Duration::from_secs(10),
        )
        .await
    }

    /// Whether the broker was found regressed.
    pub fn regressed(&self) -> bool {
        matches!(*self.status.borrow(), ClientStatus::BrokerRegressed { .. })
    }

    /// Close the session and stop the driver.
    pub async fn stop(&self) -> Result<()> {
        self.commands
            .send(Command::Close)
            .await
            .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))
    }

    /// Close the session and observe the driver ending.
    pub async fn close(mut self) {
        let _ = self.commands.send(Command::Close).await;
        while self.tasks.join_next().await.is_some() {}
    }
}

enum SessionEnd {
    Closed,
    Lost(Option<Outcome>),
}

async fn drive<C: Connector>(
    endpoint: Endpoint,
    mut connector: C,
    mut commands: mpsc::Receiver<Command>,
    status: watch::Sender<ClientStatus>,
    mut sending: bool,
    native: bool,
) {
    let explicit_cursor_reads = !sending;
    let mut backoff = Duration::from_millis(25);
    loop {
        if !matches!(*status.borrow(), ClientStatus::BrokerRegressed { .. }) {
            status.send_replace(ClientStatus::Connecting);
        }
        let end = match connector.connect().await {
            Ok((transport, exporter)) => {
                let end = run_session(
                    &endpoint,
                    transport,
                    exporter,
                    &mut commands,
                    &status,
                    &mut sending,
                    SessionMode {
                        explicit_cursor_reads,
                        native,
                    },
                )
                .await;
                match end {
                    Ok(end) => end,
                    Err(error) => SessionEnd::Lost(Some(error.outcome())),
                }
            }
            Err(error) => SessionEnd::Lost(Some(error.outcome())),
        };
        match end {
            SessionEnd::Closed => {
                status.send_replace(ClientStatus::Closed);
                return;
            }
            SessionEnd::Lost(outcome) => {
                tracing::info!(target: "rtk_sdk", "broker session lost; reconnecting");
                if !matches!(*status.borrow(), ClientStatus::BrokerRegressed { .. }) {
                    status.send_replace(ClientStatus::Disconnected(outcome));
                }
            }
        }
        let wait = tokio::time::sleep(backoff);
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _ = &mut wait => break,
                command = commands.recv() => match command {
                    None | Some(Command::Close) => {
                        status.send_replace(ClientStatus::Closed);
                        return;
                    }
                    Some(Command::Evidence { reply, .. }) => {
                        let _ = reply.send(Err(SdkError::Outcome(Outcome::JournalUnavailable)));
                    }
                    Some(Command::Control { reply, .. }) => { let _ = reply.send(Err(Outcome::TargetUnavailable.into())); }
                    Some(Command::Flush) => { sending = true; }
                    Some(Command::Domain { reply, .. }) => {
                        let _ = reply.send(Err(SdkError::Outcome(Outcome::TargetUnavailable)));
                    }
                },
            }
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

struct Session<T: FrameTransport> {
    transport: T,
    key: SigningKey,
    session: SessionId,
    batch: u64,
    corr: u64,
}

impl<T: FrameTransport> Session<T> {
    fn corr(&mut self) -> u64 {
        self.corr = self.corr.wrapping_add(1).max(1);
        self.corr
    }

    /// Send frames as one session-signed batch.
    async fn send(&mut self, frames: Vec<Frame>) -> Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        self.batch = self.batch.saturating_add(1);
        let batch = FrameBatch {
            session: self.session,
            batch: self.batch,
            frames,
        };
        let signed = Signed::sign(batch, &self.key)?;
        self.transport.send(SessionBatch::wrap(&signed)?).await?;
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

/// The proof-of-possession handshake (§4.9).
async fn handshake<T: FrameTransport>(
    endpoint: &Endpoint,
    mut transport: T,
    exporter: Option<[u8; 32]>,
) -> Result<Session<T>> {
    let identity = endpoint.identity().await?;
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
        offer: CapabilityOffer::local(endpoint.inner.supported.iter().cloned())?,
    };
    transport.send(Frame::wrap(0, &hello)?).await?;
    let frame = recv_within(&mut transport, HANDSHAKE_DEADLINE).await?;
    let challenge: Signed<BrokerChallenge> = frame.open()?;
    let statement = challenge.verify(&endpoint.inner.trust.broker)?.clone();
    statement.check(&hello)?;
    let proof = SessionProof {
        device: endpoint.device(),
        session: statement.session,
        session_key: key.verifying_key(),
        transcript: rtk_proto::transcript(&hello, &challenge)?,
        tls_exporter: exporter,
        expires: endpoint.now().saturating_add(SESSION_LIFETIME),
    };
    let proof = Signed::sign(proof, endpoint.signing_key())?;
    transport
        .send(Frame::wrap(
            0,
            &SessionProve {
                proof,
                certificate: identity.certificate,
                credential: identity.credential,
            },
        )?)
        .await?;
    let ready: SessionReady = recv_within(&mut transport, HANDSHAKE_DEADLINE)
        .await?
        .open()?;
    if ready.session != statement.session {
        return Err(SdkError::Outcome(Outcome::SignatureInvalid));
    }
    Ok(Session {
        transport,
        key,
        session: statement.session,
        batch: 0,
        corr: 0,
    })
}

#[derive(Default)]
struct Inflight {
    sends: BTreeMap<u64, OutboxId>,
    ids: BTreeSet<OutboxId>,
    evidence: BTreeMap<u64, oneshot::Sender<Result<AttemptAck>>>,
    control: BTreeMap<u64, oneshot::Sender<Result<Frame>>>,
    domains: BTreeMap<u64, oneshot::Sender<Result<Frame>>>,
    /// Release these in-flight IDs at the next maintenance tick. Their actual retry due
    /// times and attempt budgets are persisted by `transmission` (§10.1).
    retry: BTreeSet<OutboxId>,
    /// Spaces whose catch-up has not ended yet.
    catching_up: BTreeMap<SpaceId, Seq>,
    /// Spaces this session resumed.
    subscribed: BTreeSet<SpaceId>,
    /// Spaces already present before this connection's handshake. New locally-created native
    /// spaces wait for their publication acknowledgment before either resume or outbox send.
    initial_spaces: BTreeSet<SpaceId>,
    /// Whether the session sent its first resume.
    resumed: bool,
    explicit_cursor_reads: bool,
    read_after: BTreeMap<SpaceId, Seq>,
    read_next: BTreeMap<SpaceId, Seq>,
}

struct SessionMode {
    explicit_cursor_reads: bool,
    native: bool,
}

async fn run_session<T: FrameTransport>(
    endpoint: &Endpoint,
    transport: T,
    exporter: Option<[u8; 32]>,
    commands: &mut mpsc::Receiver<Command>,
    status: &watch::Sender<ClientStatus>,
    sending: &mut bool,
    mode: SessionMode,
) -> Result<SessionEnd> {
    let SessionMode {
        explicit_cursor_reads,
        native,
    } = mode;
    let initial_spaces = endpoint.spaces().await?.into_iter().collect();
    let mut session = handshake(endpoint, transport, exporter).await?;
    let regressed = matches!(*status.borrow(), ClientStatus::BrokerRegressed { .. });
    if !regressed {
        status.send_replace(ClientStatus::Connected {
            session: session.session,
        });
    }
    let mut inflight = Inflight {
        explicit_cursor_reads,
        initial_spaces,
        ..Default::default()
    };
    // Resume every space from its cursor.
    if *sending {
        resume(endpoint, &mut session, &mut inflight, native).await?;
    }
    let mut changes = endpoint.changes();
    let mut maintenance_timer = Box::pin(tokio::time::sleep(MAINTENANCE_TICK));
    loop {
        let mut reads = Vec::new();
        for _ in 0..SEND_WINDOW {
            let Some((space, after)) = inflight.read_next.pop_first() else {
                break;
            };
            let corr = session.corr();
            reads.push(Frame::wrap(
                corr,
                &CursorRead {
                    space,
                    after,
                    max: 256,
                },
            )?);
        }
        if !reads.is_empty() {
            session.send(reads).await?;
        }
        let held = endpoint.broker_regressed();
        if *sending && !held && inflight.catching_up.is_empty() {
            flush(endpoint, &mut session, &mut inflight, native).await?;
        }
        flush_receipts(endpoint, &mut session).await?;
        tokio::select! {
            frame = session.transport.recv() => {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => {
                        fail_evidence(&mut inflight);
                        return Ok(SessionEnd::Lost(Some(error.outcome())));
                    }
                };
                if let Some(end) = handle_frame(endpoint, &mut inflight, status, frame).await? {
                    fail_evidence(&mut inflight);
                    return Ok(end);
                }
            }
            command = commands.recv() => match command {
                None | Some(Command::Close) => {
                    let _ = session.send(vec![Frame::wrap(0, &SessionClose { reason: None })?]).await;
                    fail_evidence(&mut inflight);
                    return Ok(SessionEnd::Closed);
                }
                Some(Command::Flush) => {
                    *sending = true;
                    resume(endpoint, &mut session, &mut inflight, native).await?;
                }
                Some(Command::Control { mut frame, reply }) => {
                    inflight.control.retain(|_, waiting| !waiting.is_closed());
                    if reply.is_closed() { continue; }
                    if inflight.control.len() >= COMMAND_CAPACITY {
                        let _ = reply.send(Err(Outcome::Overloaded.into()));
                    } else {
                        frame.corr = session.corr();
                        inflight.control.insert(frame.corr, reply);
                        session.send(vec![frame]).await?;
                    }
                }
                Some(Command::Domain { mut frame, reply }) => {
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
                Some(Command::Evidence { space, event, reply }) => {
                    // Withdrawn requests (their caller gave up) free their place first.
                    inflight.evidence.retain(|_, waiting| !waiting.is_closed());
                    let corr = session.corr();
                    if inflight.evidence.len() + inflight.domains.len() >= EVIDENCE_WINDOW {
                        let _ = reply.send(Err(SdkError::Outcome(Outcome::Overloaded)));
                    } else {
                        match Frame::wrap(corr, &AttemptAppend { space, event: *event }) {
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
            _ = changes.changed() => {
                // Spaces joined since the session started are resumed from their cursors.
                if *sending {
                    resume(endpoint, &mut session, &mut inflight, native).await?;
                }
            }
            _ = &mut maintenance_timer => {
                maintenance_timer = Box::pin(tokio::time::sleep(MAINTENANCE_TICK));
                inflight.evidence.retain(|_, waiting| !waiting.is_closed());
                inflight.control.retain(|_, waiting| !waiting.is_closed());
                inflight.domains.retain(|_, waiting| !waiting.is_closed());
                let retry = std::mem::take(&mut inflight.retry);
                for id in retry {
                    inflight.ids.remove(&id);
                }
            }
        }
    }
}

/// Resume every operational space this session has not resumed yet.
async fn resume<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
    inflight: &mut Inflight,
    native: bool,
) -> Result<()> {
    let subscribed = inflight.subscribed.clone();
    let initial_spaces = inflight.initial_spaces.clone();
    let cursors = endpoint
        .run(move |ctx| {
            let mut cursors = Vec::new();
            let principal = ctx.principal()?;
            for record in space::all(ctx.tx)? {
                if !matches!(
                    record.state,
                    SpaceState::Active | SpaceState::Contradicted | SpaceState::Leaving
                ) || subscribed.contains(&record.space)
                {
                    continue;
                }
                if native
                    && record.policy.creator == principal
                    && !initial_spaces.contains(&record.space)
                    && !ctx.tx.exists(
                        crate::native_broker::PUBLISHED_SPACE,
                        record.space.as_bytes(),
                    )?
                {
                    continue;
                }
                cursors.push(Cursor {
                    space: record.space,
                    after: record.cursor,
                });
            }
            Ok(cursors)
        })
        .await?;
    if cursors.is_empty() && inflight.resumed {
        return Ok(());
    }
    inflight.resumed = true;
    for cursor in &cursors {
        inflight.catching_up.insert(cursor.space, cursor.after);
        inflight.subscribed.insert(cursor.space);
        if inflight.explicit_cursor_reads {
            inflight.read_after.insert(cursor.space, cursor.after);
            inflight.read_next.insert(cursor.space, cursor.after);
        }
    }
    let corr = session.corr();
    let mut frames = vec![Frame::wrap(
        corr,
        &SessionResume {
            cursors: cursors.clone(),
        },
    )?];
    if native && !inflight.explicit_cursor_reads {
        for cursor in cursors {
            let corr = session.corr();
            frames.push(Frame::wrap(
                corr,
                &rtk_proto::CursorRead {
                    space: cursor.space,
                    after: cursor.after,
                    max: 128,
                },
            )?);
        }
    }
    session.send(frames).await
}

fn fail_evidence(inflight: &mut Inflight) {
    for (_, reply) in std::mem::take(&mut inflight.control) {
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

/// Send prepared outbox entries not yet in flight, within the send window.
async fn flush<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
    inflight: &mut Inflight,
    native: bool,
) -> Result<()> {
    let ids = inflight.ids.clone();
    let pending: Vec<_> = inflight.sends.values().copied().collect();
    let subscribed = if native {
        inflight.subscribed.clone()
    } else {
        BTreeSet::new()
    };
    // Consume redrive intent and admit its transmission under the same fence (§10.1).
    // A redrive committed between these steps must not make a later pass forget the fresh
    // correlation and discard the acknowledgment for the send this pass just admitted.
    let (redrives, ready) = endpoint
        .run(move |ctx| {
            let redrives = crate::transmission::take_redrives(ctx)?;
            let slots = SEND_WINDOW
                .saturating_sub(pending.iter().filter(|id| !redrives.contains(id)).count());
            if slots == 0 {
                return Ok((redrives, Vec::new()));
            }
            let candidates = crate::outbox::sendable(ctx, SEND_WINDOW * 2)?
                .into_iter()
                .filter(|(id, message)| {
                    (!native || subscribed.contains(&message.header.statement.space))
                        && (!ids.contains(id) || redrives.contains(id))
                })
                .take(slots);
            let mut ready = Vec::new();
            for (id, message) in candidates {
                if crate::transmission::admit(ctx, id)? {
                    ready.push((id, message));
                }
            }
            Ok((redrives, ready))
        })
        .await?;
    {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 40 == 0 {
            eprintln!("DBGSDK flush ready {} inflight_sends {} ids {} redrives {}", ready.len(), inflight.sends.len(), inflight.ids.len(), redrives.len());
        }
    }
    for id in redrives {
        inflight.sends.retain(|_, pending| *pending != id);
        inflight.ids.remove(&id);
        inflight.retry.remove(&id);
    }
    if ready.is_empty() {
        return Ok(());
    }
    let mut frames = Vec::new();
    for (id, message) in ready {
        let corr = session.corr();
        frames.push(
            if let Some(frame) =
                crate::space_management::self_remove_frame(endpoint, id, &message, corr).await?
            {
                frame
            } else if native {
                crate::native_broker::outbox_frame(endpoint, id, message, corr).await?
            } else {
                Frame::wrap(corr, &message)?
            },
        );
        inflight.sends.insert(corr, id);
        inflight.ids.insert(id);
    }
    session.send(frames).await
}

/// Report queued receipts and typed denials, deleting them once the session has sent them; a
/// session lost before that reports them again on the next one.
async fn flush_receipts<T: FrameTransport>(
    endpoint: &Endpoint,
    session: &mut Session<T>,
) -> Result<()> {
    let (receipts, denials) = endpoint
        .run(|ctx| crate::dispatch::pending_reports(ctx.tx, 64))
        .await?;
    if receipts.is_empty() && denials.is_empty() {
        return Ok(());
    }
    let mut frames = Vec::new();
    if !receipts.is_empty() {
        let corr = session.corr();
        frames.push(Frame::wrap(
            corr,
            &Receipts {
                receipts: receipts.iter().map(|(_, r)| r.clone()).collect(),
            },
        )?);
    }
    for (_, denial) in &denials {
        let corr = session.corr();
        frames.push(Frame::wrap(corr, denial)?);
    }
    session.send(frames).await?;
    endpoint
        .run(move |ctx| {
            for (key, _) in &receipts {
                ctx.tx.delete(kind::RECEIPT_OUT, key)?;
            }
            for (key, _) in &denials {
                ctx.tx.delete(kind::DENIAL_OUT, key)?;
            }
            Ok(())
        })
        .await
}

async fn handle_frame(
    endpoint: &Endpoint,
    inflight: &mut Inflight,
    status: &watch::Sender<ClientStatus>,
    frame: Frame,
) -> Result<Option<SessionEnd>> {
    if let Some(reply) = inflight
        .control
        .remove(&frame.corr)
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
    if frame.is::<rtk_broker::wire::NoticeDeliver>() {
        endpoint.apply_initial_broker_notice(frame.open()?).await?;
    } else if frame.is::<Deliver>() {
        let deliver: Deliver = frame.open()?;
        // Receipts and denials were queued with the item; the session sends them.
        match endpoint.process_delivery(deliver).await {
            Ok(_) => {}
            Err(SdkError::Outcome(Outcome::NotFound)) => {}
            Err(error) => {
                eprintln!("DBGSDK delivery not processed {:?}", error);
                tracing::warn!(target: "rtk_sdk", outcome = %error.outcome(), "delivery not processed; it is redelivered on resume");
            }
        }
    } else if frame.is::<SendAccepted>() {
        let accepted: SendAccepted = frame.open()?;
        if let Some(id) = inflight.sends.remove(&frame.corr) {
            let broker = endpoint.inner.trust.broker;
            accepted.receipt.verify(&broker)?;
            let annotation = accepted.annotation;
            let dbg_seq = annotation.statement.seq;
            let dbg_space = annotation.statement.space;
            let taken = endpoint
                .run_changed(move |ctx| {
                    receive::take(ctx, receive::Sequenced::Accepted { id, annotation })
                })
                .await?;
            if matches!(taken, receive::Taken::Already) {
                let info = endpoint.run(move |ctx| {
                    let entry = outbox::load(ctx.tx, id)?;
                    let cursor = space::find(ctx.tx, dbg_space)?.map(|r| r.cursor);
                    Ok(format!("entry {:?} cursor {:?} seq {:?} held {:?}", entry.map(|e| std::mem::discriminant(&e.state)), cursor, dbg_seq, crate::receive::message(ctx.tx, dbg_space, dbg_seq)?.map(|m| (m.sender, m.status, m.header.statement.sender_device, m.header.statement.kind.clone(), m.header.statement.op_class, m.annotation.statement.header_digest))))
                }).await;
                eprintln!("DBGSDK already {:?}", info);
            }
            eprintln!("DBGSDK accepted {:?} -> {}", id, match &taken { receive::Taken::Applied(_) => "applied", receive::Taken::Held => "HELD", receive::Taken::Already => "already" });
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
    } else if frame.is::<Refused>() {
        let refused: Refused = frame.open()?;
        if let Some(id) = inflight.sends.remove(&frame.corr) {
            refuse(endpoint, inflight, id, refused.outcome).await?;
        } else if let Some(reply) = inflight.evidence.remove(&frame.corr) {
            let _ = reply.send(Err(SdkError::Outcome(refused.outcome)));
        }
    } else if frame.is::<Overloaded>() {
        if let Some(id) = inflight.sends.remove(&frame.corr) {
            endpoint
                .run(move |ctx| crate::transmission::definite_refusal(ctx, id))
                .await?;
            inflight.retry.insert(id);
        } else if let Some(reply) = inflight.evidence.remove(&frame.corr) {
            let _ = reply.send(Err(SdkError::Outcome(Outcome::Overloaded)));
        }
    } else if frame.is::<AttemptAck>() {
        let ack: AttemptAck = frame.open()?;
        if let Some(reply) = inflight.evidence.remove(&frame.corr) {
            let _ = reply.send(Ok(ack));
        }
    } else if frame.is::<CursorEnd>() {
        let end: CursorEnd = frame.open()?;
        if let Some(after) = inflight.read_after.get(&end.space).copied() {
            if end.through < after {
                endpoint.set_regressed(true);
                status.send_replace(ClientStatus::BrokerRegressed {
                    space: end.space,
                    held: after,
                    broker: end.through,
                });
                return Ok(None);
            }
            if end.through > after {
                // A page boundary is not the stream's high-water mark. Read until the
                // broker answers the same cursor before releasing the offline outbox.
                inflight.read_after.insert(end.space, end.through);
                inflight.read_next.insert(end.space, end.through);
            } else {
                inflight.read_after.remove(&end.space);
                inflight.catching_up.remove(&end.space);
            }
            return Ok(None);
        }
        let held = endpoint
            .run(move |ctx| Ok(space::find(ctx.tx, end.space)?.map(|r| r.cursor)))
            .await?;
        inflight.catching_up.remove(&end.space);
        if let Some(held) = held
            && end.through < held
        {
            // The broker's record is older than this endpoint's own state (§4.6, §19). The
            // endpoint stops E2/E3 work before anyone is told.
            tracing::warn!(target: "rtk_sdk", "broker-record-regressed");
            endpoint.set_regressed(true);
            status.send_replace(ClientStatus::BrokerRegressed {
                space: end.space,
                held,
                broker: end.through,
            });
        }
    } else if frame.is::<Denial>() {
        let denial: Denial = frame.open()?;
        endpoint
            .run_changed(move |ctx| {
                ctx.tx.put(
                    kind::DENIAL,
                    &crate::store::seq_key(denial.message.space, denial.message.seq),
                    &denial.outcome,
                )
            })
            .await?;
    } else if frame.is::<SessionClose>() {
        let close: SessionClose = frame.open()?;
        return Ok(Some(SessionEnd::Lost(close.reason)));
    }
    Ok(None)
}

async fn refuse(
    endpoint: &Endpoint,
    inflight: &mut Inflight,
    id: OutboxId,
    outcome: Outcome,
) -> Result<()> {
    eprintln!("DBGSDK refuse {:?} {:?}", id, outcome);
    inflight.ids.remove(&id);
    match outcome {
        Outcome::Overloaded | Outcome::OutcomeUnknown { reason: None } => {
            if outcome == Outcome::Overloaded {
                endpoint
                    .run(move |ctx| crate::transmission::definite_refusal(ctx, id))
                    .await?;
            }
            // The broker may already have sequenced it. Preserve its signed header, MLS bytes
            // and idempotency key so the retry resolves the original send or pending commit.
            inflight.retry.insert(id);
        }
        Outcome::EpochStale => {
            endpoint
                .run(move |ctx| crate::transmission::definite_refusal(ctx, id))
                .await?;
            // Catch up on the missing commit first; the same header is re-sealed and retried.
            let commit = endpoint
                .run_changed(move |ctx| {
                    let Some(entry) = outbox::load(ctx.tx, id)? else {
                        return Ok(false);
                    };
                    if matches!(entry.kind, outbox::EntryKind::Commit(_)) {
                        outbox::unlink_refused(ctx, &entry)?;
                        space::commit_refused(ctx, &entry)?;
                        let mut entry = entry;
                        entry.state = EntryState::Failed(Outcome::EpochStale);
                        outbox::store(ctx.tx, &entry)?;
                        return Ok(true);
                    }
                    if let Err(error) = outbox::reseal(ctx, id) {
                        if error.outcome() != Outcome::TargetBurned {
                            return Err(error);
                        }
                        outbox::unlink_refused(ctx, &entry)?;
                        let mut entry = entry;
                        entry.state = EntryState::Failed(Outcome::BurnedBeforeDelivery);
                        outbox::store(ctx.tx, &entry)?;
                        return Ok(true);
                    }
                    Ok(false)
                })
                .await?;
            if !commit {
                inflight.ids.insert(id);
                inflight.retry.insert(id);
            }
        }
        other => {
            endpoint
                .run_changed(move |ctx| {
                    if let Some(mut entry) = outbox::load(ctx.tx, id)? {
                        outbox::unlink_refused(ctx, &entry)?;
                        if matches!(entry.kind, outbox::EntryKind::Commit(_)) {
                            space::commit_refused(ctx, &entry)?;
                        }
                        entry.state = EntryState::Failed(other);
                        outbox::store(ctx.tx, &entry)?;
                    }
                    Ok(())
                })
                .await?;
        }
    }
    Ok(())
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

    /// Resolve a reported regression once the owner has reconciled with the broker.
    pub fn resolve_regression(&self) {
        self.set_regressed(false);
    }

    /// The typed denial a recipient returned for one of this endpoint's messages.
    pub async fn denial(&self, message: rtk_types::MessageRef) -> Result<Option<Outcome>> {
        self.run(move |ctx| {
            ctx.tx.get(
                kind::DENIAL,
                &crate::store::seq_key(message.space, message.seq),
            )
        })
        .await
    }
}
