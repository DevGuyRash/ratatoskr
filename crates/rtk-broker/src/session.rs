//! Sessions (§4.9): proof-of-possession establishment, per-request proofs, frame dispatch and
//! each session's delivery state.
//!
//! # Establishment
//!
//! `session.hello` → the broker's signed `session.challenge` (with both capability offers and
//! the selection, §23.4) → `session.prove`: the device signs the transcript with its device key,
//! certifying a fresh session key and, on direct TLS, the connection's TLS exporter value. The
//! broker verifies the proof, the principal credential against a pinned org root
//! (`rtk-identity`), and the device certificate's signature, refuses revoked devices and
//! principals, and answers `session.ready`. Every later WSS frame batch and HTTPS request is
//! signed with the session key; HTTPS proofs carry a timestamp and a nonce inside a bounded
//! replay window (ID-4.9-SESSION). A second live session presenting the same device key closes
//! both with `device-duplicate` (ID-4.4-CLONE).
//!
//! # Delivery
//!
//! A session subscribes to a space from a cursor. The subscription starts in catch-up mode: the
//! session reads the space log by cursor from the store, delivering authority notices (burns,
//! policy changes) in the range before the messages (§15.2), then switches to the live fan-out.
//! When its bounded live channel fills, the fan-out marks it lagging and it catches up again;
//! its memory never grows with the backlog.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use futures::StreamExt;
use rtk_crypto::{OsRng, VerifyingKey};
use rtk_proto::{
    AttemptAppend, BrokerChallenge, CapabilityOffer, CapabilitySelection, ClientHello, Cursor,
    CursorEnd, CursorRead, Denial, Frame, FrameBatch, HttpRequestProof, Overloaded, Receipts,
    Refused, SendMessage, SessionClose, SessionId, SessionProve, SessionReady, SessionResume,
    Signed, caps, ops as core_ops,
};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use tokio::sync::{mpsc, oneshot};

use crate::context::{Caller, Shared};
use crate::error::{BrokerError, BrokerResult};
use crate::hub::{Closer, Live, Liveness, SessionLink, Subscriber};
use crate::identity_admission::Vouched;
use crate::router::{Router, ServiceRequest};
use crate::space::{Command, handle, run_compute};
use crate::wire::{self, AUTHORITY_CAP, LogRecord, Recipient, ViewClass, classify, decode, frame};

/// Whether `(cap, op)` is one of the broker's own operations.
pub(crate) fn is_core(cap: &str, op: &str) -> bool {
    match cap {
        rtk_types::capabilities::FILE_USE => matches!(op, "sequencer.key" | "file.read"),
        caps::SIGNATURE_BINDING => matches!(
            op,
            core_ops::SESSION_HELLO
                | core_ops::SESSION_CHALLENGE
                | core_ops::SESSION_PROVE
                | core_ops::SESSION_READY
                | core_ops::SESSION_RESUME
                | core_ops::SESSION_CLOSE
                | core_ops::SEND
                | "endpoint.register"
                | crate::endpoint_state::OBSERVE_SPACE
                | "endpoint.startup"
                | crate::succession::INSTALLED
                | crate::succession::FILES
                | crate::succession::KEYS
                | crate::succession::fresh::SETTLE
                | crate::endpoint_state::REJOIN_POINT
                | "endpoint.checkpoint"
                | "endpoint.feeds"
                | crate::report_tag::CHECK
                | crate::cut::VOUCHED
                | crate::endpoint_feeds::SPACE_FEEDS
                | "burn.sync"
                | crate::burn_feed::CLOSED
                | crate::compact::COMPACT
                | crate::read_claim::READ_CLAIM
                | crate::read_claim::CLAIM_WITH_EVIDENCE
                | "space.forwarders.read"
                | crate::retention_policy::READ
                | "retention.policy"
                | "endpoint.evidence"
                | crate::endpoint_evidence::EVIDENCE_GAP
                | core_ops::SEND_ACCEPTED
                | core_ops::DELIVER
                | core_ops::RECEIPTS
                | core_ops::DENIAL
                | wire::ops::REPORTS_READ
                | wire::ops::REPORTS_KEPT
                | core_ops::CURSOR_READ
                | core_ops::CURSOR_END
                | wire::ops::SPACE_CREATE
                | wire::ops::SPACE_CREATED
                | wire::ops::COMMIT
                | wire::ops::WELCOME
                | wire::ops::NOTICE
                | wire::ops::POLICY
                | wire::ops::JOIN_REQUEST
                | wire::ops::READMITTERS_READ
                | wire::ops::READMITTERS
                | wire::ops::LEAVE
                | wire::ops::BRIDGE_HANDOFF
                | wire::ops::BRIDGE_HANDOFF_READ
                | wire::ops::BRIDGE_HANDOFFS
                | wire::ops::INTRODUCTION_PUBLISH
                | wire::ops::INTRODUCTION_CARD_READ
                | wire::ops::INTRODUCTION_CARDS
                | wire::ops::INTRODUCTION_SUBMIT
                | wire::ops::INTRODUCTION_LIST
                | wire::ops::INTRODUCTIONS
                | wire::ops::INTRODUCTION_READ
                | wire::ops::INTRODUCTION_CONTENT
                | wire::ops::INTRODUCTION_ACROSS
                | wire::ops::ACCEPTED
                | wire::ops::PUSH_REGISTER
                | wire::ops::SPACE_SEARCH
                | wire::ops::SPACE_SEARCH_RESULTS
                | wire::ops::POST_MODERATION
                | wire::ops::SEND_CHILD
                | wire::ops::SEND_RELAYED
                | wire::ops::COMMIT_RELAYED
                | wire::ops::BLOB_PUT
                | wire::ops::BLOB_SEAL
                | wire::ops::BLOB_GET
                | wire::ops::BLOB_CHUNK
                | wire::ops::BLOB_DELETE
                | wire::ops::BUDGET_SETTLE
                | wire::ops::BUDGET_SETTLED
        ),
        caps::EVIDENCE_JOURNAL => matches!(
            op,
            core_ops::ATTEMPT_APPEND
                | core_ops::ATTEMPT_ACK
                | wire::ops::APPROVAL_CONSUMPTION
                | wire::ops::APPROVAL_CONSUMPTION_STATUS
        ),
        caps::TYPED_OUTCOMES => true,
        AUTHORITY_CAP => true,
        _ => false,
    }
}

fn authority_diagnostics(entries: Vec<crate::CommittedAuthority>) -> wire::AuthorityHeads {
    let heads = entries.iter().map(|entry| entry.head).collect();
    let events = entries
        .into_iter()
        .filter_map(|entry| {
            let crate::AuthorityChange::Core(event) = entry.change else {
                return None;
            };
            // These statements may carry private tokens or consent manifests. A head is enough
            // to expose their commit position without disclosing the statement body.
            match *event {
                rtk_proto::AuthorityEvent::PolicyGeneration { .. }
                | rtk_proto::AuthorityEvent::ConsentFilterChange { .. }
                | rtk_proto::AuthorityEvent::QuietHoursChange { .. }
                | rtk_proto::AuthorityEvent::ControllerSetChange(_)
                | rtk_proto::AuthorityEvent::ControllerVeto(_)
                | rtk_proto::AuthorityEvent::IdentityRecord { .. } => None,
                event => Some((entry.head, event)),
            }
        })
        .collect();
    wire::AuthorityHeads { heads, events }
}

/// Whether `(cap, op)` is one of the cursor reads that a fail-closed broker still serves (§19): a
/// cursor read, a resume of delivery from cursors, and ending the session. Its rosters and its log
/// may be older than somebody's removal, so whoever connects gets nothing else, neither an
/// attachment nor what the broker knows of other people.
pub(crate) fn is_read(cap: &str, op: &str) -> bool {
    cap == caps::SIGNATURE_BINDING
        && matches!(
            op,
            core_ops::CURSOR_READ | core_ops::SESSION_RESUME | core_ops::SESSION_CLOSE
        )
}

/// Whether `(cap, op)` only asks for something, so that its answer can be dropped and the same request sent
/// again. [`is_read`] is about something else: what a fail-closed broker still answers.
pub(crate) fn only_asks(cap: &str, op: &str) -> bool {
    match cap {
        rtk_types::capabilities::FILE_USE => matches!(op, "sequencer.key" | "file.read"),
        caps::SIGNATURE_BINDING => matches!(
            op,
            core_ops::CURSOR_READ
                | "space.forwarders.read"
                | wire::ops::BLOB_GET
                | wire::ops::SPACE_SEARCH
                | wire::ops::JOIN_CARD
                | wire::ops::READMITTERS_READ
                | wire::ops::BRIDGE_HANDOFF_READ
                | "endpoint.feeds"
                | crate::endpoint_feeds::SPACE_FEEDS
                | "endpoint.evidence"
                | crate::report_tag::CHECK
                | crate::cut::VOUCHED
                | "burn.sync"
                | crate::burn_feed::CLOSED
                | crate::succession::FILES
                | crate::succession::KEYS
        ),
        caps::EVIDENCE_JOURNAL => op == wire::ops::APPROVAL_CONSUMPTION,
        AUTHORITY_CAP => matches!(
            op,
            wire::ops::IDENTITY_LOG
                | wire::ops::AUTHORITY_HEADS
                | wire::ops::LINK_DIAGNOSTIC
                | wire::ops::NOTIFY_GET
                | wire::ops::WEBHOOK_GET
                | wire::ops::BRIDGE_GET
        ),
        _ => false,
    }
}

/// The capabilities this broker offers: every active mandatory-security capability, plus the
/// optional ones it implements: PostgreSQL fencing on that backend, and the capabilities its
/// registered services handle (each one registered and active, checked at registration).
pub(crate) fn broker_offer(
    postgres: bool,
    services: impl IntoIterator<Item = rtk_types::CapabilityId>,
) -> CapabilityOffer {
    let mut ids: Vec<rtk_types::CapabilityId> = rtk_proto::mandatory()
        .map(|def| def.capability_id())
        .chain(services)
        .collect();
    if let Some(def) = rtk_types::capabilities::lookup(rtk_types::capabilities::FILE_USE) {
        ids.push(def.capability_id());
    }
    if let Some(def) = rtk_types::capabilities::lookup(rtk_types::capabilities::WAKE_JOIN) {
        ids.push(def.capability_id());
    }
    if postgres && let Ok(id) = "store.postgres.fenced".parse() {
        ids.push(id);
    }
    CapabilityOffer {
        evidence_build: rtk_env::evidence_build(),
        ..CapabilityOffer::local(ids).unwrap_or_default()
    }
}

/// How a session's proof is bound to the channel it arrived on (§4.9). The session-key
/// signatures on every batch and request are the baseline on every path; each path adds what it
/// can on top.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelBinding {
    /// Native direct TLS: the proof signs this connection's TLS exporter value.
    Exporter([u8; 32]),
    /// A browser from an allowed `Origin`: the WebSocket API exposes no exporter, and the device
    /// must be certified `host-trusting` (a browser session is never native, §3.4 path 3).
    Browser,
    /// Behind the configured TLS-terminating proxy, which authenticated to the broker with its
    /// client certificate: an exporter would bind only to the proxy, so the proof carries none;
    /// no forwarded client-binding value is ever accepted.
    Proxied,
}

/// A challenge awaiting the device's proof.
struct Pending {
    hello: ClientHello,
    challenge: Signed<BrokerChallenge>,
    at: Timestamp,
}

/// The nonces of accepted HTTPS request proofs, each kept until the last instant its proof is
/// valid (its timestamp plus the replay window), ordered by that instant, with a set for
/// lookups.
type NonceWindow = (BTreeSet<(Timestamp, [u8; 16])>, HashSet<[u8; 16]>);

/// Back off empty catch-up pages while standing or storage is temporarily unavailable.
pub(crate) const DELIVERY_RETRY: std::time::Duration = std::time::Duration::from_millis(25);

pub(crate) fn ended(closer: &Closer, expires: Timestamp, now: Timestamp) -> Option<Outcome> {
    if closer.reason().is_none() && expires <= now {
        closer.close(Outcome::TimedOut);
    }
    closer.reason()
}

/// An established session.
pub(crate) struct Session {
    /// Last shared log size at which this session's certificate was current.
    checked_kt: AtomicU64,
    pub(crate) cluster_managed: bool,
    pub(crate) ownership_until: Arc<AtomicU64>,
    /// Admission lasts for the session, not the lifetime of work handed to an actor.
    _permit: tokio::sync::OwnedSemaphorePermit,
    pub(crate) id: SessionId,
    pub(crate) caller: Caller,
    /// The latest home-broker probation assertion for a proxied session.
    pub(crate) probationary: AtomicBool,
    /// For a proxied session, the peer homing the device (its requests are never forwarded);
    /// `None` for a session of a device homed here, connected or socketless.
    pub(crate) origin: Option<rtk_proto::BrokerId>,
    pub(crate) session_key: VerifyingKey,
    pub(crate) selection: CapabilitySelection,
    pub(crate) expires: Timestamp,
    batch: AtomicU64,
    nonces: Mutex<NonceWindow>,
    /// The subscriptions and the frames ready to send.
    pub(crate) outbox: tokio::sync::Mutex<Outbox>,
    /// Reserve home capacity against all partner waits together (§15.2).
    peer_slots: crate::lanes::PeerSlots,
    /// Places for questions to the homes of devices that this session adds.
    pub(crate) questions: tokio::sync::Semaphore,
    /// The session's bounded live channel. Whoever pumps deliveries holds this lock while it
    /// waits; subscribing needs only the outbox, so a waiting pump never blocks a resume.
    pub(crate) live: tokio::sync::Mutex<mpsc::Receiver<Live>>,
    /// One scheduler shared by the HTTPS requests of this session (§5).
    pub(crate) http_lanes: std::sync::OnceLock<crate::lanes::HttpLanes>,
    /// One coalesced notification slot: new catch-up work wakes every delivery consumer.
    pub(crate) delivery_changed: tokio::sync::watch::Sender<()>,
    pub(crate) closer: Arc<Closer>,
    pub(crate) liveness: Arc<Liveness>,
}

/// Pending challenges and live sessions.
pub(crate) struct Sessions {
    pending: Mutex<HashMap<SessionId, Pending>>,
    live: Mutex<HashMap<SessionId, Arc<Session>>>,
    admission: Arc<tokio::sync::Semaphore>,
    revocation_page: AtomicU64,
    recheck: Mutex<BTreeSet<PrincipalId>>,
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
    bytes
}

impl Sessions {
    pub(crate) fn end_all<P, J>(&self, shared: &Arc<Shared<P, J>>)
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let sessions: Vec<_> = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for session in sessions {
            session.closer.close(Outcome::Failed);
            self.end(shared, &session);
        }
    }
    pub(crate) fn cluster_sessions(&self) -> Vec<Arc<Session>> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|session| session.cluster_managed)
            .cloned()
            .collect()
    }
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            pending: Mutex::default(),
            live: Mutex::default(),
            admission: Arc::new(tokio::sync::Semaphore::new(capacity)),
            revocation_page: AtomicU64::new(0),
            recheck: Mutex::default(),
        }
    }

    fn reserve<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
    ) -> BrokerResult<tokio::sync::OwnedSemaphorePermit>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let ended: Vec<_> = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|session| session.ended(shared.now()).is_some())
            .cloned()
            .collect();
        for session in ended {
            self.end(shared, &session);
        }
        self.admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(shared.limits.retry_after_ms),
            })
    }

    /// Step 2: answer a hello with a signed challenge.
    pub(crate) async fn hello<P, J>(
        &self,
        shared: &Shared<P, J>,
        hello: ClientHello,
    ) -> BrokerResult<Signed<BrokerChallenge>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let durability = shared.journals.primary.primary_durability().await?;
        let mut offer = shared.offer.clone();
        offer
            .ids
            .retain(|id| id.as_str() != rtk_types::capabilities::STORE_E1);
        if durability.supports_e1()
            && let Some(def) = rtk_types::capabilities::lookup(rtk_types::capabilities::STORE_E1)
        {
            offer.ids.insert(def.capability_id());
        }
        let now = shared.now();
        let selection = rtk_proto::negotiate(&offer, &hello.offer)?;
        let session = SessionId::from_bytes(random());
        let challenge = BrokerChallenge {
            broker: shared.broker_id(),
            session,
            hello: hello.digest()?,
            nonce: random(),
            offer,
            selection,
            issued_at: now,
            key_changes: crate::keys::KeyNews::of(shared)?,
        };
        let key = shared.keys.signing().clone();
        let challenge =
            run_compute(shared, move || Ok(Signed::sign(challenge.clone(), &key)?)).await?;
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let timeout = shared.limits.handshake_timeout_ms;
        pending.retain(|_, p| now.saturating_since(p.at).as_millis() < timeout);
        if pending.len() >= shared.limits.max_connections {
            return Err(BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(shared.limits.retry_after_ms),
            });
        }
        pending.insert(
            session,
            Pending {
                hello,
                challenge: challenge.clone(),
                at: now,
            },
        );
        Ok(challenge)
    }

    /// Step 3: verify the proof and establish the session. `exporter` is the TLS exporter of the
    /// connection the proof arrived on (direct TLS), from `address`.
    pub(crate) async fn prove<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        prove: SessionProve,
        address: std::net::IpAddr,
        binding: ChannelBinding,
        liveness: Liveness,
    ) -> BrokerResult<Arc<Session>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let now = shared.now();
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&prove.proof.statement.session)
            .ok_or(BrokerError::refused(Outcome::SignatureInvalid))?;
        if now.saturating_since(pending.at).as_millis() >= shared.limits.handshake_timeout_ms {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        let certificate = prove.certificate.statement.clone();
        if certificate.device != pending.hello.device {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        if binding == ChannelBinding::Browser
            && certificate.client_class != rtk_types::ClientClass::HostTrusting
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let exporter = match binding {
            ChannelBinding::Exporter(value) => Some(value),
            ChannelBinding::Browser | ChannelBinding::Proxied => None,
        };
        let device_key = certificate.device_key;
        let proof = prove.proof.clone();
        let hello = pending.hello.clone();
        let challenge = pending.challenge.clone();
        let verified = run_compute(shared, move || {
            // A proof that does not verify, or that names another transcript or channel, is a
            // failed proof of possession.
            let statement = proof
                .verify(&device_key)
                .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))?;
            statement
                .check(&hello, &challenge, exporter)
                .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))?;
            Ok(statement.clone())
        })
        .await?;
        if let Some(authority) = &prove.authority {
            shared.renew_authority(decode(authority)?).await?;
        }
        let credential = verify_credential(shared, &prove.credential, now).await?;
        if credential.principal_id != certificate.principal {
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
        if shared
            .federation
            .as_ref()
            .is_some_and(|federation| federation.home_of(credential.org).is_some())
        {
            // A principal a peer homes connects to its home broker, which forwards its
            // requests here (§18.1).
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
        let asker = crate::limits::Subject::Address(address);
        enlist(shared, self, asker, &certificate).await?;
        verify_certificate(shared, &prove.certificate, &credential, now, false).await?;
        let page = self.revocation_page.load(Ordering::Acquire);
        if shared
            .is_revoked(certificate.principal, certificate.device)
            .await?
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if !shared.limiter.allow(
            "sessions",
            &[(
                crate::limits::Subject::Device((certificate.principal, certificate.device)),
                shared.rates.sessions,
            )],
            now,
        ) {
            return Err(BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(shared.rates.sessions.per_ms),
            });
        }
        if !shared.appointed.is_empty()
            && let Some(home) = &prove.home
            && let Ok(home) = decode(home)
        {
            crate::succession::switch::hear_probation(
                shared,
                &home,
                &certificate,
                credential.org,
                now,
            );
        }
        let probationary = shared
            .probationary(credential.org, credential.principal_id)
            .await?;
        let expires = verified
            .expires
            .min(now.saturating_add(DurationMs::from_millis(shared.limits.session_ttl_ms)))
            .min(certified_until(
                &prove.credential.statement,
                &credential,
                now,
            ));
        if expires <= now {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        let caller = Caller {
            device: certificate.device,
            principal: certificate.principal,
            org: credential.org,
            key: device_key,
            probationary,
            certificate: prove.certificate.clone(),
            credential: prove.credential.clone(),
        };
        let (tx, rx) = mpsc::channel(shared.limits.subscription_buffer);
        let closer = Arc::new(Closer::default());
        let liveness = Arc::new(liveness);
        let session = Arc::new(Session {
            checked_kt: AtomicU64::new(0),
            cluster_managed: true,
            ownership_until: Arc::new(AtomicU64::new(0)),
            _permit: self.reserve(shared)?,
            id: verified.session,
            caller: caller.clone(),
            probationary: AtomicBool::new(caller.probationary),
            origin: None,
            session_key: verified.session_key,
            selection: pending.challenge.statement.selection.clone(),
            expires,
            batch: AtomicU64::new(0),
            nonces: Mutex::new((BTreeSet::new(), HashSet::new())),
            outbox: tokio::sync::Mutex::new(Outbox::new(
                tx.clone(),
                &pending.challenge.statement.selection,
            )),
            peer_slots: Default::default(),
            questions: tokio::sync::Semaphore::new(crate::identity_admission::QUESTIONS),
            live: tokio::sync::Mutex::new(rx),
            http_lanes: Default::default(),
            delivery_changed: tokio::sync::watch::channel(()).0,
            closer: closer.clone(),
            liveness: liveness.clone(),
        });
        crate::device_sessions::claim(shared, self, &session).await?;
        shared
            .hub
            .register(
                caller.address(),
                SessionLink {
                    session: session.id,
                    tx,
                    closer,
                    liveness,
                },
            )
            .await
            .map_err(BrokerError::refused)?;
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        live.insert(session.id, session.clone());
        self.registered(page, caller.principal);
        crate::partner_hook::returned(shared, &caller);
        rtk_env::log::ready(rtk_env::log::Step::Session);
        Ok(session)
    }

    /// A proxied session for a device homed at `peer`, whose home broker authenticated the
    /// device's session (§18.1): the credential must chain to a pinned org root, the certificate
    /// must verify under its admitting key, and neither may be revoked.
    pub(crate) async fn proxy<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        peer: rtk_proto::BrokerId,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        credential: Signed<rtk_proto::PrincipalCredential>,
        probationary: bool,
    ) -> BrokerResult<Arc<Session>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        self.server_side(shared, Some(peer), certificate, credential, probationary)
            .await
    }

    /// A socketless session of a device homed here, whose frames go to a sink instead of a
    /// connection (§17.3 member delivery webhooks; bridges and notify delivery likewise):
    /// checked like a proxied session, refused `device-duplicate` while the device has a live
    /// session, and ended when the device connects.
    pub(crate) async fn socketless<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        credential: Signed<rtk_proto::PrincipalCredential>,
    ) -> BrokerResult<Arc<Session>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        self.server_side(shared, None, certificate, credential, false)
            .await
    }

    /// A session the broker runs for a device without a connection: proxied for `origin`'s
    /// device, or socketless for a device homed here.
    async fn server_side<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        origin: Option<rtk_proto::BrokerId>,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        credential: Signed<rtk_proto::PrincipalCredential>,
        home_probationary: bool,
    ) -> BrokerResult<Arc<Session>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let now = shared.now();
        let page = self.revocation_page.load(Ordering::Acquire);
        let verified =
            verify_origin(shared, &certificate, &credential, now, origin.is_some()).await?;
        let presented = credential.statement.clone();
        let statement = certificate.statement.clone();
        let probationary = home_probationary
            || shared
                .probationary(verified.org, verified.principal_id)
                .await?;
        let caller = Caller {
            device: statement.device,
            principal: statement.principal,
            org: verified.org,
            key: statement.device_key,
            probationary,
            certificate,
            credential,
        };
        let selection = rtk_proto::negotiate(
            &shared.offer,
            &CapabilityOffer::local(
                rtk_proto::mandatory()
                    .chain(rtk_types::capabilities::lookup(
                        rtk_types::capabilities::FILE_USE,
                    ))
                    .map(|def| def.capability_id()),
            )?,
        )?;
        let (tx, rx) = mpsc::channel(shared.limits.subscription_buffer);
        let closer = Arc::new(Closer::default());
        let liveness = Arc::new(match origin {
            Some(_) => Liveness::proxied(),
            None => Liveness::passive(),
        });
        let session = Arc::new(Session {
            checked_kt: AtomicU64::new(0),
            cluster_managed: false,
            ownership_until: Arc::new(AtomicU64::new(0)),
            _permit: self.reserve(shared)?,
            id: SessionId::from_bytes(random()),
            caller: caller.clone(),
            probationary: AtomicBool::new(caller.probationary),
            origin,
            session_key: statement.device_key,
            selection: selection.clone(),
            expires: certified_until(&presented, &verified, now)
                .min(now.saturating_add(DurationMs::from_millis(shared.limits.session_ttl_ms))),
            batch: AtomicU64::new(0),
            nonces: Mutex::new((BTreeSet::new(), HashSet::new())),
            outbox: tokio::sync::Mutex::new(Outbox::new(tx.clone(), &selection)),
            peer_slots: Default::default(),
            questions: tokio::sync::Semaphore::new(crate::identity_admission::QUESTIONS),
            live: tokio::sync::Mutex::new(rx),
            http_lanes: Default::default(),
            delivery_changed: tokio::sync::watch::channel(()).0,
            closer: closer.clone(),
            liveness: liveness.clone(),
        });
        let link = SessionLink {
            session: session.id,
            tx,
            closer,
            liveness,
        };
        match origin {
            Some(_) => shared.hub.register(caller.address(), link).await,
            None => shared.hub.register_passive(caller.address(), link),
        }
        .map_err(BrokerError::refused)?;
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session.id, session.clone());
        self.registered(page, caller.principal);
        rtk_env::log::ready(rtk_env::log::Step::Session);
        Ok(session)
    }

    /// A live session by ID.
    pub(crate) fn get(&self, id: SessionId, now: Timestamp) -> Option<Arc<Session>> {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        live.get(&id)
            .filter(|s| s.expires > now && s.closer.reason().is_none())
            .cloned()
    }

    /// End a session.
    pub(crate) fn end<P, J>(&self, shared: &Arc<Shared<P, J>>, session: &Session)
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        // Explicit close, expiry and the WSS registration guard can race.
        // Fence queued commands first. Only the owner of the registration
        // releases the device claim and tells partners that it ended.
        session.closer.close(Outcome::Failed);
        if self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session.id)
            .is_none()
        {
            return;
        }
        if session.cluster_managed {
            let shared_task = shared.clone();
            let device = session.caller.device;
            let principal = session.caller.principal;
            let id = session.id;
            shared
                .tracker
                .spawn(rtk_env::log::task(rtk_env::log::Step::Worker, async move {
                    // Shutdown joins cleanup rather than canceling it. A stalled primary still
                    // has a bounded deadline, after which the short ownership lease expires.
                    let deadline = std::time::Duration::from_millis(
                        shared_task.limits.handshake_timeout_ms.min(5_000),
                    );
                    if !matches!(
                        tokio::time::timeout(
                            deadline,
                            crate::device_sessions::release(&shared_task, principal, device, id)
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        rtk_env::log::failure(
                            rtk_env::log::Step::Ownership,
                            &Outcome::TargetUnavailable,
                        );
                    }
                }));
        }
        shared.hub.unregister(session.caller.address(), session.id);
        if session.origin.is_none()
            && let Some(federation) = &shared.federation
        {
            federation.session_ended(session.caller.address(), session.id);
        }
    }

    /// The watcher publishes a page before taking its live snapshot. Either
    /// that snapshot includes this session or we see the change after insertion.
    fn registered(&self, page: u64, principal: PrincipalId) {
        if self.revocation_page.load(Ordering::Acquire) != page {
            self.recheck
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(principal);
        }
    }

    /// Follow every applied page in order, including changes during admission.
    /// Directory checks have an independent schedule.
    pub(crate) async fn watch_revocations<P, J>(
        self: Arc<Self>,
        shared: Arc<Shared<P, J>>,
        mut cursor: u64,
    ) where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let follow = async {
            let mut retries = 0u64;
            loop {
                let page = shared
                    .journals
                    .primary
                    .revocations(Some(cursor), shared.limits.catch_up_page)
                    .await;
                let mut changed =
                    std::mem::take(&mut *self.recheck.lock().unwrap_or_else(|e| e.into_inner()));
                let mut caught_up = true;
                match page {
                    Ok(rows) => {
                        retries = 0;
                        caught_up = rows.len() < shared.limits.catch_up_page;
                        if let Some(last) = rows.last() {
                            cursor = last.0;
                            self.revocation_page.store(cursor, Ordering::Release);
                        }
                        for (_, scope, _) in rows {
                            if let rtk_proto::Scope::Principal(principal) = scope {
                                changed.insert(principal);
                            }
                        }
                    }
                    Err(error) => {
                        rtk_env::log::retry(
                            rtk_env::log::Step::Journal,
                            {
                                retries += 1;
                                retries
                            },
                            &rtk_types::HasOutcome::outcome(&error),
                        );
                    }
                }
                if !changed.is_empty() {
                    let affected: Vec<_> = self
                        .live
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .values()
                        .filter(|s| changed.contains(&s.caller.principal))
                        .cloned()
                        .collect();
                    for session in affected {
                        if session.ended(shared.now()).is_some() {
                            continue;
                        }
                        let principal = session.caller.principal;
                        match shared
                            .journal_revoked(None, principal, session.caller.device)
                            .await
                        {
                            Ok(true) => session.closer.close(Outcome::PolicyDenied),
                            Ok(false) => {}
                            Err(_) => {
                                self.recheck
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(principal);
                            }
                        }
                    }
                }
                if caught_up {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            }
        };
        tokio::select! {
            () = shared.cancel.cancelled() => {}
            () = follow => {}
        }
    }

    /// Action checks consult the authority directly. Idle connections also end
    /// on revocation, without waiting for the remote device to send another frame.
    pub(crate) async fn watch_authority<P, J>(self: Arc<Self>, shared: Arc<Shared<P, J>>)
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let Some(service) = &shared.enrollment else {
            return;
        };
        let every = |seconds| tokio::time::sleep(std::time::Duration::from_secs(seconds));
        // Whom the authority revoked is asked from the beginning at every start: what was done
        // about it already changes nothing, and what a stop cut off goes on.
        let expulsions = async {
            let mut revoked = 0;
            let mut retries = VecDeque::new();
            loop {
                every(EXPULSIONS).await;
                revoked = self
                    .expel_revoked(&shared, service, revoked, &mut retries)
                    .await;
            }
        };
        // A declaration lapses, and an objection window ends, though nobody writes anything.
        let journals = async {
            loop {
                every(JOURNALS).await;
                let live = self.sessions();
                let principals: std::collections::BTreeSet<_> = live
                    .iter()
                    .map(|session| session.caller.principal)
                    .collect();
                for principal in principals {
                    crate::identity::followed(&shared, Some(&self), principal).await;
                }
            }
        };
        let standing = async {
            loop {
                every(1).await;
                for session in self.sessions() {
                    if session.ended(shared.now()).is_some() {
                        continue;
                    }
                    match shared
                        .inactive(
                            session.caller.principal,
                            session.caller.device,
                            Some(session.caller.org),
                        )
                        .await
                    {
                        Ok(false) => continue,
                        Ok(true) => session.closer.close(Outcome::PolicyDenied),
                        // Too many questions at once say nothing about this one's standing. The
                        // next round asks again, and every action still asks for itself.
                        Err(BrokerError::Overloaded { .. }) => continue,
                        Err(_) => session.closer.close(Outcome::TargetUnavailable),
                    };
                }
            }
        };
        // The first two wait for journals, which may be slow or away. Nobody stays connected for that.
        tokio::select! {
            () = shared.cancel.cancelled() => {}
            () = expulsions => {}
            () = journals => {}
            () = standing => {}
        }
    }

    /// Put out whom the org's authority revoked since `from` (§4.7), and return from where to ask
    /// next: whoever could not be put out now is met again.
    async fn expel_revoked<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        service: &Arc<dyn crate::DeviceCodeService>,
        from: u64,
        retries: &mut VecDeque<PrincipalId>,
    ) -> u64
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let (next, principals) = match service.revoked(from).await {
            Ok(answer) => answer,
            Err(error) => {
                rtk_env::log::failure(rtk_env::log::Step::Session, &error.outcome());
                (from, vec![])
            }
        };
        // Give new pages the first turn. Rotate at most eight old failures per round,
        // even on a page read error. Snapshot the count before adding new failures.
        let retry_count = retries.len().min(8);
        let mut work = principals;
        work.extend(retries.drain(..retry_count));
        for principal in work {
            let put_out = async {
                for expelled in crate::identity::follow(shared, Some(self), principal).await? {
                    crate::authority::expel(shared, self, principal, expelled).await?;
                }
                Ok::<_, BrokerError>(())
            };
            // One that has to wait holds up nobody else.
            if let Err(error) = put_out.await {
                rtk_env::log::failure(rtk_env::log::Step::Session, &error.outcome());
                retries.push_back(principal);
            }
        }
        next
    }

    fn sessions(&self) -> Vec<Arc<Session>> {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        live.values().cloned().collect()
    }

    /// The live sessions of `principal`'s devices.
    pub(crate) fn devices_of(&self, principal: PrincipalId) -> Vec<crate::DeviceAddress> {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.caller.principal == principal)
            .map(|s| s.caller.address())
            .collect()
    }
}

/// After how many seconds each time [`Sessions::watch_authority`] asks whom the authority revoked, and
/// has it read the journals of the principals that are connected.
const EXPULSIONS: u64 = 5;
const JOURNALS: u64 = 60;

/// How long a session lasts that a device opened with a lapsed credential its identity authority
/// has renewed in the log: enough to read the renewal from the principal's journal. Only its length
/// is limited: it may do what any session of the device may, and may be opened again. The authority
/// has certified the principal beyond this time, and the device is listed and not revoked, so it
/// gains nothing it would not have with the renewal in hand.
const RENEWAL_SESSION: DurationMs = DurationMs::from_mins(10);

/// How long a session rests on `verified`, what [`verify_credential`] made of `presented`. Where the
/// presented one has lapsed and the log carries its renewal, the device gets the time to read that,
/// and comes back with it.
fn certified_until(
    presented: &rtk_proto::PrincipalCredential,
    verified: &rtk_proto::PrincipalCredential,
    now: Timestamp,
) -> Timestamp {
    if presented == verified {
        verified.expiry
    } else {
        verified.expiry.min(now.saturating_add(RENEWAL_SESSION))
    }
}

/// A forwarding broker checks the same binding as the final sequencer before
/// recording any return route. A local socketless device instead uses our KT.
pub(crate) async fn verify_origin<P, J>(
    shared: &Arc<Shared<P, J>>,
    certificate: &Signed<rtk_proto::DeviceCertificate>,
    credential: &Signed<rtk_proto::PrincipalCredential>,
    now: Timestamp,
    remote: bool,
) -> BrokerResult<rtk_proto::PrincipalCredential>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let verified = verify_credential(shared, credential, now).await?;
    let statement = &certificate.statement;
    if verified.principal_id != statement.principal {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    if !remote
        && shared
            .federation
            .as_ref()
            .is_some_and(|federation| federation.home_of(verified.org).is_some())
    {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    // Whoever relays a request proves nothing of the device: the credential alone says whose it
    // is, and a peer's org says so only of its own people (§18.1).
    if remote
        && crate::identity::of_another_org(shared, verified.principal_id, verified.org).await?
    {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    if remote {
        verified.require_home().map_err(BrokerError::refused)?;
    }
    verify_certificate(shared, certificate, &verified, now, remote).await?;
    let revoked = shared
        .revoked_in(
            statement.principal,
            statement.device,
            remote.then_some(verified.org),
        )
        .await?;
    if revoked {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    Ok(verified)
}

/// Verify a credential under the pinned root of its org and a currently certified authority key.
///
/// A credential that has lapsed counts as the one the hosted log carries in its place, when the
/// org's authority renewed it there (§4.1): the entry was checked under a current authority key
/// when it was published. The device must still be listed in that same entry, and neither it nor
/// its principal may be revoked, which the callers check for every credential alike.
pub(crate) async fn verify_credential<P, J>(
    shared: &Shared<P, J>,
    credential: &Signed<rtk_proto::PrincipalCredential>,
    now: Timestamp,
) -> BrokerResult<rtk_proto::PrincipalCredential>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    crate::kt::refresh(shared).await?;
    let trust = crate::org_root::trust(shared, credential.statement.org).await?;
    let kt = shared.kt.clone();
    let credential = credential.clone();
    run_compute(shared, move || {
        let held = &credential.statement;
        // Preserve the mismatch verdict. Trying all authority certificates
        // below would turn it into a generic lack of admission.
        if held.home_nonce.is_some() {
            held.require_home().map_err(BrokerError::refused)?;
        }
        let listed = kt
            .entry(held.principal_id)?
            .into_iter()
            .flat_map(|entry| entry.credentials)
            .find(|listed| {
                listed == held
                    || rtk_identity::renews(held, listed)
                    || rtk_identity::replaces(held, listed, now)
            });
        let (root, authorities) = trust.known(listed.is_some())?;
        for authority in authorities {
            if let Ok(verified) =
                rtk_identity::verify_principal_credential(&credential, authority, root, now)
            {
                return Ok(verified);
            }
        }
        listed
            .filter(|listed| {
                listed != held
                    && now >= listed.issued_at
                    && now < listed.expiry
                    && authorities
                        .iter()
                        .any(|authority| credential.verify(&authority.key).is_ok())
            })
            .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))
    })
    .await
}

/// Have the log list the device `certificate` is of, where the org's own authority enrolled it and
/// this broker did not see that: a person at the authority's machine, or a device a recovery code
/// admitted. Whoever connects or relays can claim that a device is such a one, so the authority is
/// asked only so often on behalf of `asker`.
async fn enlist<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    asker: crate::limits::Subject,
    certificate: &rtk_proto::DeviceCertificate,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // A space appointment never authorizes enrollment into a new home log.
    if !shared.appointed.is_empty() {
        return Ok(());
    }
    let Some(service) = &shared.enrollment else {
        return Ok(());
    };
    let listed = shared
        .kt
        .entry(certificate.principal)?
        .is_some_and(|entry| entry.devices.iter().any(|listed| listed == certificate));
    if listed {
        return Ok(());
    }
    if !shared
        .limiter
        .allow("listing", &[(asker, shared.rates.lookups)], shared.now())
    {
        return Err(BrokerError::Overloaded {
            retry_after: DurationMs::from_millis(shared.rates.lookups.per_ms),
        });
    }
    // Another device of the principal may have linked it, which the principal's journal says. A
    // principal that begins on probation is on it before it is listed (§13.3).
    crate::identity::follow(shared, Some(sessions), certificate.principal).await?;
    match service
        .listing(certificate.principal, certificate.device)
        .await?
    {
        Some(listing) => crate::kt::list(shared, listing).await,
        None => Ok(()),
    }
}

/// Authenticate a device as one of its principal's admitted devices, with exactly the key its
/// certificate names (§4.1, §4.3): a certificate is only as good as the authority behind its
/// binding of device, key and principal, and a self-signed one alone proves nothing about whose
/// device it is.
///
/// - When the hosted KT log has an entry for the principal, its device set is the authenticated
///   state of which devices and keys exist (the identity authority publishes it, §7.6): the
///   certificate must be listed there exactly, whoever admitted it (the device itself, another
///   device, the recovery signer, or the org's enrollment service).
/// - An appointed sequencer additionally requires the installed binding and
///   the live roster certificate for every device, including org enrollments.
///   Together they attest to an existing admission even without a hosted entry.
/// - Otherwise, without an entry, only a certificate the org's identity authority signed itself (org
///   enrollment of an agent or service, §4.2) authenticates the binding.
/// - A proxied session's device (`vouched`) was authenticated by its home broker, a pinned peer
///   homing the device's org, against that org's KT, which this broker does not host (§18.1).
///
/// A certificate one device of the principal signed for another stays good when the signer rotates its
/// key or is removed (§4.5, §4.7): the log holds it word for word, with the key the device proves here.
/// One that a device of somebody else signed needs that person's confirmation by the authority.
pub(crate) async fn verify_certificate<P, J>(
    shared: &Arc<Shared<P, J>>,
    certificate: &Signed<rtk_proto::DeviceCertificate>,
    credential: &rtk_proto::PrincipalCredential,
    now: Timestamp,
    vouched: bool,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    crate::kt::refresh(shared).await?;
    let appointed = !shared.appointed.is_empty();
    if appointed {
        crate::succession::check_any(shared, certificate, credential.org).await?;
    }
    let kt = shared.kt.clone();
    let trust = match crate::org_root::trust(shared, credential.org).await {
        Ok(trust) => Some(trust),
        // A proxied device's org is its home broker's to pin.
        Err(BrokerError::Refused(Outcome::NotAdmitted)) if vouched => None,
        Err(error) => return Err(error),
    };
    // Revoked in this principal's own journal: the signer was a device of this principal, and of
    // nobody else.
    let link = match certificate.statement.admitted_by {
        rtk_proto::Admitter::Device(admitter) if admitter != certificate.statement.device => {
            let principal = certificate.statement.principal;
            let removed = shared.journals.is_revoked(principal, admitter).await?;
            let replay = !vouched
                && !appointed
                && kt.entry(principal)?.is_some_and(|entry| {
                    (removed || entry.devices.iter().any(|cert| cert.device == admitter))
                        && entry
                            .attributes
                            .iter()
                            .any(|a| matches!(a, rtk_kt::KtAttribute::EnrollmentCertificate(_)))
                });
            let verified = if replay {
                crate::identity::recoveries(shared, principal)
                    .await?
                    .verified_link(certificate)
            } else {
                None
            };
            Some((removed, verified))
        }
        _ => None,
    };
    let certificate = certificate.clone();
    let credential = credential.clone();
    run_compute(shared, move || {
        let refused = || BrokerError::refused(Outcome::NotAdmitted);
        let statement = &certificate.statement;
        if statement.principal != credential.principal_id {
            return Err(refused());
        }
        let principal = statement.principal;
        let entry = kt.entry(principal)?;
        if let Some(entry) = &entry
            && !entry.devices.iter().any(|listed| listed == statement)
        {
            return Err(refused());
        }
        let listed = entry.is_some() || vouched || appointed;
        let trusted = || trust.as_ref().ok_or_else(refused)?.known(entry.is_some());
        match statement.admitted_by {
            rtk_proto::Admitter::OrgEnrollment(org) => {
                // The org's enrollment service admits only its own agents and services.
                if org != credential.org
                    || !matches!(
                        credential.kind,
                        rtk_proto::PrincipalKind::Agent | rtk_proto::PrincipalKind::Service
                    )
                {
                    return Err(refused());
                }
                let (root, authorities) = trusted()?;
                authorities
                    .iter()
                    .any(|authority| {
                        authority.verify(root, now).is_ok()
                            && certificate.verify(&authority.key).is_ok()
                    })
                    .then_some(())
                    .ok_or_else(refused)
            }
            _ if !listed => Err(refused()),
            rtk_proto::Admitter::Device(admitter) if admitter == statement.device => {
                certificate.verify(&statement.device_key)?;
                Ok(())
            }
            rtk_proto::Admitter::Device(admitter) => {
                let own = entry.as_ref().is_some_and(|entry| {
                    entry.devices.iter().any(|listed| listed.device == admitter)
                });
                // The home broker looked at a proxied device in its own log.
                if vouched || appointed {
                    return Ok(());
                }
                let (removed, verified) = link.ok_or_else(refused)?;
                if own || removed {
                    // In a signed history the admitting key was checked at the
                    // link's journal position. Never fall back on a failed replay.
                    let valid = match verified {
                        Some(valid) => valid,
                        None if entry.as_ref().is_some_and(|entry| entry.attributes.iter().any(|a| matches!(a, rtk_kt::KtAttribute::EnrollmentCertificate(_)))) => false,
                        None => kt.link_signer(statement)?.is_some_and(|key| certificate.verify(&key).is_ok()),
                    };
                    if !valid {
                        use rtk_env::log::{Step, note};
                        note!(Warn, Step::Session, "linked certificate lacks the admitting device's signature at admission", principal, outcome = Outcome::NotAdmitted);
                        return Err(refused());
                    }
                    return Ok(());
                }
                // A parent or separate human approved the agent. Its key is not a member of the new
                // set and cannot authorize subsequent adds.
                let proof = entry
                    .as_ref()
                    .and_then(|e| e.sponsored_admission())
                    .ok_or_else(refused)?;
                let (root, authorities) = trusted()?;
                authorities
                    .iter()
                    .any(|authority| {
                        rtk_identity::DeviceSet::from_sponsored(
                            certificate.clone(),
                            proof,
                            authority,
                            root,
                            credential.kind,
                            None,
                        )
                        .is_ok()
                    })
                    .then_some(())
                    .ok_or_else(refused)
            }
            // The recovery signer's key is not published; the KT listing (or the home broker)
            // vouches for the admission.
            rtk_proto::Admitter::RecoverySigner(signer) if signer == principal => Ok(()),
            rtk_proto::Admitter::RecoverySigner(_) => Err(refused()),
        }
    })
    .await
}

impl Session {
    /// Revalidate durable authority at the action boundary, even if a post-commit close was
    /// interrupted. Only a home broker may allow recovery cursor reads while
    /// authority is unavailable. A known revocation always ends the session.
    pub(crate) async fn current<P, J>(
        &self,
        shared: &Shared<P, J>,
        recovery_read: bool,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        if let Some(reason) = self.ended(shared.now()) {
            return Err(BrokerError::refused(reason));
        }
        rtk_env::failpoint!("broker.session_standing")
            .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?;
        let standing = async {
            crate::device_sessions::check(shared, self).await?;
            if !shared.appointed.is_empty() {
                crate::succession::check_removal(
                    &shared.journals,
                    self.caller.principal,
                    self.caller.device,
                )
                .await
                .inspect_err(|error| {
                    if error.outcome() == Outcome::NotAdmitted {
                        self.closer.close(Outcome::NotAdmitted);
                    }
                })?;
            }
            if shared.keys.cluster {
                crate::kt::refresh(shared).await?;
                let size = shared.kt.head().size;
                if self.origin.is_none() && self.checked_kt.load(Ordering::Acquire) < size {
                    let kt = shared.kt.clone();
                    let certificate = self.caller.certificate.statement.clone();
                    let removed = run_compute(shared, move || {
                        Ok(kt
                            .entry(certificate.principal)?
                            .is_some_and(|entry| !entry.devices.contains(&certificate)))
                    })
                    .await?;
                    if removed {
                        self.closer.close(Outcome::NotAdmitted);
                        return Err(BrokerError::refused(Outcome::NotAdmitted));
                    }
                    self.checked_kt.fetch_max(size, Ordering::Release);
                }
            }
            match shared.caller_revoked(&self.caller).await {
                Ok(true) => {
                    self.closer.close(Outcome::PolicyDenied);
                    Err(BrokerError::refused(Outcome::PolicyDenied))
                }
                Ok(false) => Ok(()),
                Err(_) if recovery_read && shared.appointed.is_empty() && !shared.keys.cluster => {
                    Ok(())
                }
                Err(error) => Err(error),
            }
        };
        tokio::time::timeout(answer_wait(), standing)
            .await
            .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?
    }

    /// Why the session can no longer act, if it cannot: it was closed (ended by the client,
    /// revoked, taken for a clone, ...) or it expired. Checked before every request is
    /// dispatched, so nothing runs on a session after it ends.
    pub(crate) fn ended(&self, now: Timestamp) -> Option<Outcome> {
        ended(&self.closer, self.expires, now)
    }

    /// Subscribe to `space` after `after`, starting in catch-up.
    pub(crate) async fn subscribe<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        cursor: Cursor,
    ) -> BrokerResult<()>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        // A device that was removed and added again, or readmitted, subscribes anew.
        let mut outbox = self.outbox.lock().await;
        if outbox.follows(cursor.space) {
            return Ok(());
        }
        // Refused before anything is subscribed, so a refusal leaves nothing to undo.
        check_cursor(cursor.after)?;
        // This future owns the subscription until the outbox takes it.
        // Cancellation at any await drops it, including before the reply.
        let subscriber = Arc::new(Subscriber {
            closer: self.closer.clone(),
            session: self.id,
            tx: outbox.tx.clone(),
            lagged: AtomicBool::new(true),
        });
        outbox
            .subscribing
            .retain(|_, pending| pending.strong_count() > 0);
        // Do not replace the old recipient and replay cursor underneath
        // a removal still awaiting handoff, including a deferred check.
        if outbox.subscribing.contains_key(&cursor.space)
            || outbox
                .spaces
                .get(&cursor.space)
                .is_some_and(|sub| sub.pending() || outbox.in_flight(cursor.space))
        {
            return Err(crate::lanes::overloaded(&shared.limits));
        }
        outbox
            .subscribing
            .insert(cursor.space, Arc::downgrade(&subscriber));
        drop(outbox);
        let (reply, response) = oneshot::channel();
        rtk_env::failpoint!("broker.before_subscribe")
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        handle(shared, cursor.space).submit(
            Command::Subscribe {
                caller: self.caller.clone(),
                after: cursor.after,
                subscriber: Arc::downgrade(&subscriber),
                reply,
            },
            DurationMs::from_millis(shared.limits.retry_after_ms),
        )?;
        let subscribed = response
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??;
        let start = Seq(subscribed.recipient.joined_at.0.saturating_sub(1)).max(cursor.after);
        let mut outbox = self.outbox.lock().await;
        outbox.subscribing.remove(&cursor.space);
        outbox.spaces.insert(
            cursor.space,
            Sub {
                recipient: subscribed.recipient,
                delivered: start,
                queued: CatchUp::Live,
                retry: None,
                page_budget: DeliveryBudget::default(),
                check_budget: DeliveryBudget::default(),
                subscriber: Some(subscriber),
                catch_up: CatchUp::Notices {
                    from: after(start),
                    through: None,
                },
                burns: subscribed.burns,
            },
        );
        self.delivery_changed.send_replace(());
        Ok(())
    }

    /// Up to `max` frames ready to send, taking at most one completed catch-up page.
    /// A pending store read never owns either delivery lock.
    pub(crate) async fn ready_frames<P, J>(
        &self,
        shared: &Arc<Shared<P, J>>,
        max: usize,
    ) -> BrokerResult<Vec<Frame>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        // Going idle after a handoff does not require a second standing read.
        if self.live.lock().await.is_empty() && !self.delivery_pending().await {
            return Ok(Vec::new());
        }
        let recovery = shared.journals.mode() == crate::journal::ServingMode::FailClosed;
        let standing = if rtk_env::failpoint!("broker.delivery_standing").is_err() {
            Err(BrokerError::refused(Outcome::JournalUnavailable))
        } else {
            self.current(shared, recovery).await
        };
        if let Err(error) = standing {
            if matches!(
                error.outcome(),
                Outcome::JournalUnavailable | Outcome::Overloaded
            ) {
                // Keep the authenticated connection available for recovery reads/retries,
                // but release no queued content while standing cannot be established. An
                // authority with too many questions says nothing about this device.
                return Ok(Vec::new());
            }
            return Err(error);
        }
        let mut changed = self.delivery_changed.subscribe();
        {
            let mut live = self.live.lock().await;
            let mut outbox = self.outbox.lock().await;
            let frames = outbox.fill(shared, &mut live, max, &self.delivery_changed)?;
            if !frames.is_empty() || outbox.checking.is_empty() {
                return Ok(frames);
            }
        }
        // Usually the actor answers within this pump pass. Neither lock
        // travels across the wait, and a slow decision gets only one tick.
        let _ = tokio::time::timeout(DELIVERY_RETRY, changed.changed()).await;
        self.outbox
            .lock()
            .await
            .collect_check(shared.limits.retry_after_ms)
    }

    /// Whether something is still to be sent: catch-up work, or live frames that a page's byte
    /// limit or unavailable standing left buffered.
    pub(crate) async fn delivery_pending(&self) -> bool {
        let outbox = self.outbox.lock().await;
        outbox.pending()
    }

    /// Wait for the next live item (cancellation-safe: nothing is taken from the channel unless
    /// it is returned).
    pub(crate) async fn next_live(&self) -> Option<Live> {
        let mut live = self.live.lock().await;
        // Another poll could have made work ready while we waited for the
        // receiver. Recheck before freeing another bounded channel slot.
        let outbox = self.outbox.lock().await;
        if outbox.pending() {
            return Some(Live::CatchUp);
        }
        let follows = !outbox.spaces.is_empty();
        drop(outbox);
        if follows {
            rtk_env::failpoints::rendezvous("broker.subscriber_idle").await;
        }
        live.recv().await
    }

    /// Take in a live item [`Session::next_live`] returned.
    pub(crate) async fn absorb(&self, live: Live) {
        self.outbox.lock().await.absorb(live);
    }

    /// Verify a WSS frame batch: signed with the session key, for this session, and numbered
    /// above every batch before it (a replay is refused).
    pub(crate) async fn verify_batch<P, J>(
        &self,
        shared: &Shared<P, J>,
        batch: Signed<FrameBatch>,
    ) -> BrokerResult<Vec<Frame>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let key = self.session_key;
        let id = self.id;
        let batch = run_compute(shared, {
            let batch = batch.clone();
            move || {
                let statement = batch.verify(&key)?;
                if statement.session != id {
                    return Err(BrokerError::refused(Outcome::SignatureInvalid));
                }
                Ok(statement.clone())
            }
        })
        .await?;
        let previous = self.batch.load(Ordering::Acquire);
        if batch.batch <= previous
            || self
                .batch
                .compare_exchange(previous, batch.batch, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        Ok(batch.frames)
    }

    /// Verify an HTTPS request proof over method, path, body hash, timestamp and nonce, inside
    /// the replay window, with a nonce never accepted before (§4.9). A nonce is remembered until
    /// its proof can no longer be valid, so a replay is refused for as long as it could pass the
    /// window; when the session's nonce memory is full of live nonces, a new request is refused
    /// `overloaded` (retry when the oldest expires) rather than forgetting one that is still
    /// live.
    pub(crate) fn verify_request(
        &self,
        proof: &Signed<HttpRequestProof>,
        method: &str,
        path: &str,
        body: &[u8],
        clock: &dyn rtk_env::Clock,
        limits: &crate::config::Limits,
    ) -> BrokerResult<()> {
        let window = DurationMs::from_millis(limits.replay_window_ms);
        let statement = proof
            .verify(&self.session_key)
            .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))?;
        if statement.session != self.id
            || statement.method != method
            || statement.path != path
            || statement.body_hash != rtk_crypto::sha256(body)
        {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        let mut nonces = self.nonces.lock().unwrap_or_else(|e| e.into_inner());
        // Check freshness in admission order, even if workers completed out of order.
        let now = clock.now();
        let skew = if statement.timestamp > now {
            statement.timestamp.saturating_since(now)
        } else {
            now.saturating_since(statement.timestamp)
        };
        if skew > window {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        let (by_expiry, seen) = &mut *nonces;
        while let Some(&(expiry, nonce)) = by_expiry.first() {
            if expiry >= now {
                break;
            }
            by_expiry.pop_first();
            seen.remove(&nonce);
        }
        if seen.contains(&statement.nonce) {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        if seen.len() >= limits.nonce_cache {
            let oldest = by_expiry.first().map_or(now, |(expiry, _)| *expiry);
            return Err(BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(
                    oldest.saturating_since(now).as_millis().max(1),
                ),
            });
        }
        by_expiry.insert((statement.timestamp.saturating_add(window), statement.nonce));
        seen.insert(statement.nonce);
        Ok(())
    }
}

/// How far a subscription's catch-up has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CatchUp {
    /// Live: deliver items from the fan-out.
    Live,
    /// First pass: authority notices in the range, from `from`.
    Notices { from: Seq, through: Option<Seq> },
    /// Second pass: everything else in the range, from `from`; notices up to `noticed` were sent
    /// in the first pass.
    Items { from: Seq, noticed: Seq },
    /// After re-arming the live fan-out, one more read to the head.
    Tail,
}

struct Sub {
    recipient: Recipient,
    delivered: Seq,
    subscriber: Option<Arc<Subscriber>>,
    catch_up: CatchUp,
    // A queued page can outlive its cursor advance, even across several
    // byte-limited handoffs. Remember which pass produced its frames.
    queued: CatchUp,
    retry: Option<(tokio::time::Instant, std::time::Duration)>,
    page_budget: DeliveryBudget,
    check_budget: DeliveryBudget,
    burns: Arc<crate::hub::Burns>,
}

impl Sub {
    fn wait(&mut self, delay_ms: u64) {
        self.retry = Some((tokio::time::Instant::now(), delivery_interval(delay_ms)));
    }

    fn pending(&self) -> bool {
        self.retry.is_some()
            || self
                .subscriber
                .as_ref()
                .is_some_and(|s| self.catch_up != CatchUp::Live || s.lagged.load(Ordering::Acquire))
    }
}

/// A frame waiting to be sent, with the space-log item it carries (its space, position, and
/// the space's burn count when its content was produced), if it carries one.
struct Ready {
    frame: Frame,
    item: Option<(SpaceId, Seq, u64)>,
}

/// Only the outbox advances a cursor, after collecting a successful page.
const PAGE_READS: usize = 2;

fn delivery_interval(ms: u64) -> std::time::Duration {
    std::time::Duration::from_millis(ms).max(DELIVERY_RETRY)
}

/// Slow but healthy work must eventually get a long enough turn. Keep
/// page and decision budgets separate so replaying a successful page
/// cannot reset the allowance for a slow decision on its contents.
#[derive(Default)]
struct DeliveryBudget(std::time::Duration);

impl DeliveryBudget {
    fn yield_due(&mut self, started: tokio::time::Instant, retry_ms: u64) -> bool {
        let cap = crate::federation::ANSWER_WAIT;
        let allowance = self.0.max(delivery_interval(retry_ms)).min(cap);
        if started.elapsed() < allowance {
            return false;
        }
        self.0 = (allowance * 2).min(cap);
        true
    }
}

struct Reading {
    space: SpaceId,
    started: tokio::time::Instant,
    cancel: tokio_util::sync::CancellationToken,
    result: oneshot::Receiver<BrokerResult<Page>>,
}

struct Page {
    through: Seq,
    frames: Vec<Ready>,
    last: Option<Seq>,
    removed_at: Option<Seq>,
}

/// One bounded handoff per space. Only a completed check can release
/// its frames. Deferral discards them and starts again from the log.
struct Checking {
    started: tokio::time::Instant,
    space: SpaceId,
    frames: Vec<Ready>,
    burns: Arc<crate::hub::Burns>,
    result: oneshot::Receiver<BrokerResult<(u64, Vec<Release>)>>,
}

enum Release {
    Keep,
    Header,
    Skip,
}

/// A session's delivery state.
pub(crate) struct Outbox {
    joins: bool,
    pub(crate) tx: mpsc::Sender<Live>,
    spaces: BTreeMap<SpaceId, Sub>,
    subscribing: BTreeMap<SpaceId, std::sync::Weak<Subscriber>>,
    checking: Vec<Checking>,
    last_page: Option<SpaceId>,
    reading: Vec<Reading>,
    ready: VecDeque<Ready>,
}

pub(crate) fn wake_joins(selection: &CapabilitySelection) -> bool {
    selection
        .ids
        .iter()
        .any(|id| id.as_str() == rtk_types::capabilities::WAKE_JOIN)
}

impl Outbox {
    fn follows(&self, space: SpaceId) -> bool {
        self.spaces
            .get(&space)
            .is_some_and(|sub| sub.subscriber.is_some())
    }

    fn in_flight(&self, space: SpaceId) -> bool {
        self.reading.iter().any(|read| read.space == space)
            || self.checking.iter().any(|batch| batch.space == space)
            || self
                .ready
                .iter()
                .any(|entry| entry.item.is_some_and(|(id, ..)| id == space))
    }

    fn new(tx: mpsc::Sender<Live>, selection: &CapabilitySelection) -> Self {
        Self {
            joins: wake_joins(selection),
            tx,
            spaces: BTreeMap::new(),
            subscribing: BTreeMap::new(),
            checking: Vec::new(),
            last_page: None,
            reading: Vec::new(),
            ready: VecDeque::new(),
        }
    }

    /// Buffered work must stay within the outbox budget even during standing failures.
    fn pending(&self) -> bool {
        !self.ready.is_empty()
            || !self.checking.is_empty()
            || self.spaces.values().any(Sub::pending)
    }

    /// Take in one live item or frame.
    fn absorb(&mut self, live: Live) {
        match live {
            Live::CatchUp => {}
            Live::Frame(frame) => self.ready.push_back(Ready { frame, item: None }),
            Live::Item(item) => {
                let Some(sub) = self.spaces.get_mut(&item.space) else {
                    return;
                };
                let Some(subscriber) = &sub.subscriber else {
                    return;
                };
                if item.seq <= sub.delivered {
                    return;
                }
                if self.checking.iter().any(|batch| batch.space == item.space) {
                    subscriber.lagged.store(true, Ordering::Release);
                    return;
                }
                if sub.catch_up != CatchUp::Live {
                    // Fan-out is already armed during Tail. Its snapshot
                    // may predate this item, so read again before going live.
                    if sub.catch_up == CatchUp::Tail {
                        subscriber.lagged.store(true, Ordering::Release);
                    }
                    return;
                }
                let Some(Ok(frame)) = (item.seq == after(sub.delivered))
                    .then(|| item.frame_for(sub.recipient, self.joins))
                else {
                    // A gap or unusable frame: read it from the store, live delivery resumes after.
                    sub.catch_up = CatchUp::Notices {
                        from: after(sub.delivered),
                        through: None,
                    };
                    return;
                };
                if let Some(frame) = frame {
                    sub.queued = CatchUp::Live;
                    self.ready.push_back(Ready {
                        frame,
                        item: Some((item.space, item.seq, item.burns)),
                    });
                }
                sub.delivered = item.seq;
                if ends_stay(&item.record, item.seq, sub.recipient) {
                    sub.subscriber = None;
                }
            }
        }
    }

    /// Drain live items and accept at most one completed catch-up page before handoff.
    fn fill<P, J>(
        &mut self,
        shared: &Arc<Shared<P, J>>,
        live: &mut mpsc::Receiver<Live>,
        max: usize,
        changed: &tokio::sync::watch::Sender<()>,
    ) -> BrokerResult<Vec<Frame>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        // A broker starts in one serving mode. In fail-closed mode only stored cursor
        // catch-up is allowed; unsolicited live frames are never an alternate dispatch path.
        if shared.journals.mode() == crate::journal::ServingMode::FailClosed {
            while live.try_recv().is_ok() {}
        }
        // A byte-limited batch can leave part of a blocked space's page
        // queued. Do not charge those frames against the other space's page.
        let held = self
            .ready
            .iter()
            .filter(|entry| {
                entry
                    .item
                    .is_some_and(|(space, ..)| self.checking.iter().any(|b| b.space == space))
            })
            .count();
        let limit = max.saturating_add(held);
        let room = self.ready.len() < limit;
        while shared.journals.mode() != crate::journal::ServingMode::FailClosed
            && self.ready.len() < limit
        {
            match live.try_recv() {
                Ok(live) => self.absorb(live),
                Err(_) => break,
            }
        }
        // Alternate even under a continuous stream of live items. At most
        // one extra page can enter the ready queue before it drains.
        if room {
            self.collect_page(shared.limits.retry_after_ms)?;
            self.start_pages(shared, changed);
        }
        let checked = self.collect_check(shared.limits.retry_after_ms)?;
        if !checked.is_empty() {
            return Ok(checked);
        }
        // Keep room for a second space even with a one-frame page limit.
        // A slow space cannot accumulate a second batch behind the first.
        let budget = shared.limits.max_body_bytes;
        while let Some(first) = self.ready.iter().position(|entry| {
            entry
                .item
                .is_none_or(|(space, ..)| !self.checking.iter().any(|b| b.space == space))
        }) {
            // Already authorized replies need no free decision slot.
            let full = self.checking.len() == PAGE_READS;
            let first = if full {
                self.ready
                    .iter()
                    .position(|entry| entry.item.is_none())
                    .unwrap_or(first)
            } else {
                first
            };
            let Some((space, ..)) = self.ready[first].item else {
                return Ok(self
                    .ready
                    .remove(first)
                    .into_iter()
                    .map(|ready| ready.frame)
                    .collect());
            };
            if full {
                // Only preempt an overdue decision under contention.
                let Some(index) = self.checking.iter().position(|batch| {
                    self.spaces.get_mut(&batch.space).is_some_and(|sub| {
                        sub.check_budget
                            .yield_due(batch.started, shared.limits.retry_after_ms)
                    })
                }) else {
                    break;
                };
                let stalled = self.checking.remove(index);
                self.defer(stalled, shared.limits.retry_after_ms)?;
                // Discarding that space's queued suffix can change indices.
                continue;
            }
            let sub = self
                .spaces
                .get(&space)
                .ok_or(BrokerError::Failed("missing subscription"))?;
            let mut size = 0usize;
            let mut frames = Vec::new();
            let mut seqs = Vec::new();
            while frames.len() < max
                && let Some(entry) = self.ready.get(first)
                && let Some((id, seq, then)) = entry.item
                && id == space
            {
                size = size.saturating_add(entry.frame.body.len());
                if !frames.is_empty() && size > budget {
                    break;
                }
                let Some(frame) = self.ready.remove(first) else {
                    break;
                };
                if sub.burns.since(then, seq) != crate::hub::Burned::Yes {
                    seqs.push(seq);
                    frames.push(frame);
                }
            }
            if frames.is_empty() {
                continue;
            }
            let burns = sub.burns.clone();
            let recipient = sub.recipient;
            let (mut tx, result) = oneshot::channel();
            self.checking.push(Checking {
                started: tokio::time::Instant::now(),
                space,
                frames,
                burns: burns.clone(),
                result,
            });
            let owner = shared.clone();
            let notify = changed.clone();
            shared
                .tracker
                .spawn(rtk_env::log::task(rtk_env::log::Step::Worker, async move {
                    tokio::select! {
                        () = tx.closed() => {}
                        () = owner.cancel.cancelled() => {}
                        result = Self::decide(&owner, space, seqs, recipient, &burns) => {
                            let _ = tx.send(result);
                            notify.send_replace(());
                        }
                    }
                }));
        }
        Ok(Vec::new())
    }

    async fn decide<P, J>(
        shared: &Arc<Shared<P, J>>,
        space: SpaceId,
        seqs: Vec<Seq>,
        recipient: Recipient,
        burns: &crate::hub::Burns,
    ) -> BrokerResult<(u64, Vec<Release>)>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let version = burns.count();
        let result = if shared.journals.mode() == crate::journal::ServingMode::FailClosed {
            let requested = seqs.iter().copied().collect();
            shared
                .journals
                .journaled_burns(space, &requested)
                .await
                .map(|hidden| {
                    seqs.iter()
                        .map(|seq| {
                            if hidden.contains(seq) {
                                Release::Skip
                            } else {
                                Release::Keep
                            }
                        })
                        .collect()
                })
        } else {
            delivery_allowed(shared, space, seqs, recipient)
                .await
                .map(|classes| {
                    classes
                        .into_iter()
                        .map(|class| match class {
                            ViewClass::Skip => Release::Skip,
                            ViewClass::Header => Release::Header,
                            _ => Release::Keep,
                        })
                        .collect()
                })
        };
        result.map(|decisions| (version, decisions))
    }

    // Give back both the check slot and all frame storage. Re-read only
    // the unsent suffix, in the same pass, after the requested delay.
    fn defer(&mut self, batch: Checking, delay_ms: u64) -> BrokerResult<()> {
        let space = batch.space;
        let Some((_, from, _)) = batch.frames.first().and_then(|frame| frame.item) else {
            return Err(BrokerError::Failed("empty delivery check"));
        };
        let sub = self
            .spaces
            .get_mut(&space)
            .ok_or(BrokerError::Failed("missing subscription"))?;
        self.ready
            .retain(|entry| entry.item.is_none_or(|(id, ..)| id != space));
        sub.catch_up = match sub.queued {
            CatchUp::Notices { through, .. } => CatchUp::Notices { from, through },
            CatchUp::Items { noticed, .. } => CatchUp::Items { from, noticed },
            CatchUp::Live | CatchUp::Tail => {
                sub.delivered = Seq(from.0.saturating_sub(1));
                CatchUp::Notices {
                    from,
                    through: None,
                }
            }
        };
        if let Some(subscriber) = &sub.subscriber {
            subscriber.lagged.store(true, Ordering::Release);
        }
        sub.wait(delay_ms);
        Ok(())
    }

    fn collect_check(&mut self, retry_ms: u64) -> BrokerResult<Vec<Frame>> {
        use oneshot::error::TryRecvError;
        for i in 0..self.checking.len() {
            let result = match self.checking[i].result.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => continue,
                Err(TryRecvError::Closed) => return Err(BrokerError::Failed("delivery task")),
            };
            let batch = self.checking.remove(i);
            let (version, mut decisions) = match result {
                Ok(result) => result,
                Err(error) if passes(&error) => {
                    self.defer(batch, retry_delay(error, retry_ms))?;
                    return Ok(Vec::new());
                }
                Err(error) => {
                    for frame in batch.frames.into_iter().rev() {
                        self.ready.push_front(frame);
                    }
                    return Err(error);
                }
            };
            if let Some(sub) = self.spaces.get_mut(&batch.space) {
                sub.check_budget = DeliveryBudget::default();
            }
            // A completed decision may wait behind another poll. Recheck
            // intervening burns, preserving the prefix on a history miss.
            let mut stale = false;
            for (frame, decision) in batch.frames.iter().zip(&mut decisions) {
                if let Some((_, seq, _)) = frame.item {
                    match batch.burns.since(version, seq) {
                        crate::hub::Burned::No => {}
                        crate::hub::Burned::Yes => *decision = Release::Skip,
                        crate::hub::Burned::Unknown => stale = true,
                    }
                }
            }
            if stale {
                for frame in batch.frames.into_iter().rev() {
                    self.ready.push_front(frame);
                }
                return Ok(Vec::new());
            }
            let mut frames = Vec::new();
            for (ready, decision) in batch.frames.into_iter().zip(decisions) {
                match decision {
                    Release::Skip => {}
                    Release::Keep => frames.push(ready.frame),
                    Release::Header => {
                        let mut delivery = if ready.frame.is::<rtk_proto::JoinedDelivery>() {
                            ready.frame.open::<rtk_proto::JoinedDelivery>()?.delivery
                        } else {
                            ready.frame.open::<rtk_proto::Deliver>()?
                        };
                        delivery.mls.clear();
                        frames.push(Frame::wrap(ready.frame.corr, &delivery)?);
                    }
                }
            }
            return Ok(frames);
        }
        Ok(Vec::new())
    }

    fn start_pages<P, J>(
        &mut self,
        shared: &Arc<Shared<P, J>>,
        changed: &tokio::sync::watch::Sender<()>,
    ) where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        use std::ops::Bound::{Excluded, Unbounded};
        loop {
            let start = self.last_page.map_or(Unbounded, Excluded);
            let next = self
                .spaces
                .range((start, Unbounded))
                .chain(self.spaces.iter())
                .take(self.spaces.len())
                .find(|(space, sub)| {
                    sub.pending()
                        && sub
                            .retry
                            .is_none_or(|(start, delay)| start.elapsed() >= delay)
                        && !self.in_flight(**space)
                })
                .map(|(&space, _)| space);
            let Some(space) = next else { break };
            if self.reading.len() == PAGE_READS {
                // Keep the slot charged until the task has dropped its
                // read. Only request one cancellation per waiting space.
                if !self.reading.iter().any(|read| read.cancel.is_cancelled()) {
                    for read in &self.reading {
                        if let Some(sub) = self.spaces.get_mut(&read.space)
                            && sub
                                .page_budget
                                .yield_due(read.started, shared.limits.retry_after_ms)
                        {
                            read.cancel.cancel();
                            break;
                        }
                    }
                }
                break;
            }
            self.last_page = Some(space);
            let Some(sub) = self.spaces.get_mut(&space) else {
                break;
            };
            let from = match sub.catch_up {
                CatchUp::Live => {
                    let from = after(sub.delivered);
                    sub.catch_up = CatchUp::Notices {
                        from,
                        through: None,
                    };
                    from
                }
                CatchUp::Notices { from, .. } | CatchUp::Items { from, .. } => from,
                CatchUp::Tail => after(sub.delivered),
            };
            let phase = sub.catch_up;
            let recipient = sub.recipient;
            let burns = sub.burns.count();
            let joins = self.joins;
            let (mut tx, rx) = oneshot::channel();
            let cancel = tokio_util::sync::CancellationToken::new();
            self.reading.push(Reading {
                space,
                started: tokio::time::Instant::now(),
                cancel: cancel.clone(),
                result: rx,
            });
            let owner = shared.clone();
            let notify = changed.clone();
            shared.tracker.spawn(rtk_env::log::task(rtk_env::log::Step::Worker, async move {
                // Drop the losing future before returning the slot. A page
                // is read-only and no position has advanced on cancellation.
                let result = tokio::select! {
                    biased;
                    () = tx.closed() => return,
                    () = owner.cancel.cancelled() => return,
                    result = Self::read_page(&owner, space, phase, from, recipient, burns, joins) => result,
                    () = cancel.cancelled() => Err(BrokerError::refused(Outcome::TargetUnavailable)),
                };
                let _ = tx.send(result);
                notify.send_replace(());
            }));
        }
    }

    async fn read_page<P, J>(
        shared: &Arc<Shared<P, J>>,
        space: SpaceId,
        phase: CatchUp,
        from: Seq,
        recipient: Recipient,
        burns: u64,
        joins: bool,
    ) -> BrokerResult<Page>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let page = shared.limits.catch_up_page;
        // Both passes cover the same finite prefix. A busy writer cannot
        // keep advancing the goal of the notice sweep (§15.2).
        let through = match phase {
            CatchUp::Notices { through: None, .. } => {
                log_head(&shared.journals.primary, space).await?
            }
            CatchUp::Notices {
                through: Some(end), ..
            }
            | CatchUp::Items { noticed: end, .. } => end,
            CatchUp::Tail | CatchUp::Live => Seq(u64::MAX),
        };
        rtk_env::failpoints::rendezvous("broker.before_catch_up_page").await;
        let mut items = shared
            .journals
            .primary
            .read_space_from(space, from, page)
            .await?;
        items.retain(|item| item.seq <= through);
        let mut records = Vec::with_capacity(items.len());
        for item in &items {
            records.push((
                item.seq,
                item.generation,
                LogRecord::decode(&item.ciphertext)?,
            ));
        }
        let last = items.last().map(|item| item.seq);
        let mut wanted: Vec<(Seq, rtk_types::Generation, LogRecord, ViewClass)> = records
            .into_iter()
            .filter_map(|(seq, generation, record)| {
                let authority = matches!(&record, LogRecord::Notice(n) if n.notice.is_authority());
                let take = match phase {
                    CatchUp::Notices { .. } => authority,
                    CatchUp::Items { .. } => !authority,
                    // A nonempty tail starts another two-pass interval.
                    CatchUp::Tail | CatchUp::Live => false,
                };
                let class = classify(&record, seq, recipient).negotiated(joins);
                (take && class != ViewClass::Skip).then_some((seq, generation, record, class))
            })
            .collect();
        let removed_at = wanted
            .iter()
            .find(|(seq, _, record, _)| ends_stay(record, *seq, recipient))
            .map(|(seq, ..)| *seq);
        // What follows the removal in the same page is not for it.
        if let Some(removal) = removed_at {
            wanted.retain(|(seq, ..)| *seq <= removal);
        }
        let keys = shared.keys.clone();
        let frames = if wanted.is_empty() {
            Vec::new()
        } else {
            let wanted = Arc::new(wanted);
            run_compute(shared, move || {
                let signer = keys.signer();
                let mut frames = Vec::with_capacity(wanted.len());
                for (seq, generation, record, class) in wanted.iter() {
                    if let Some(frame) = frame(&signer, space, *seq, *generation, record, *class)? {
                        frames.push(Ready {
                            frame,
                            item: Some((space, *seq, burns)),
                        });
                    }
                }
                Ok(frames)
            })
            .await?
        };
        if !frames.is_empty() {
            rtk_env::failpoints::rendezvous("broker.content_snapshot").await;
        }
        Ok(Page {
            through,
            frames,
            last,
            removed_at,
        })
    }

    fn collect_page(&mut self, retry_ms: u64) -> BrokerResult<()> {
        use oneshot::error::TryRecvError;
        // Oldest completed read first, so a busy space never wins just
        // because its identifier sorts before the other subscriptions.
        let completed = self.reading.iter_mut().enumerate().find_map(|(i, read)| {
            let result = match read.result.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Closed) => Err(BrokerError::Failed("catch-up page task")),
            };
            Some((i, result))
        });
        let Some((i, result)) = completed else {
            return Ok(());
        };
        let space = self.reading.remove(i).space;
        let Some(sub) = self.spaces.get_mut(&space) else {
            return Ok(());
        };
        let Page {
            through,
            frames,
            last,
            removed_at,
        } = match result {
            Err(error) if passes(&error) => {
                sub.wait(retry_delay(error, retry_ms));
                return Ok(());
            }
            other => other?,
        };
        if !frames.is_empty() {
            sub.queued = match sub.catch_up {
                CatchUp::Notices { from, .. } => CatchUp::Notices {
                    from,
                    through: Some(through),
                },
                phase => phase,
            };
        }
        // A removal may already have detached the subscriber before
        // its handoff failed. Keep replaying up to that same removal.
        if sub.subscriber.is_some() || removed_at.is_some() {
            sub.retry = None;
        }
        self.ready.extend(frames);
        match (sub.catch_up, last) {
            (CatchUp::Notices { .. }, Some(last)) if last < through => {
                sub.catch_up = CatchUp::Notices {
                    from: after(last),
                    through: Some(through),
                };
            }
            (CatchUp::Notices { .. }, _) => {
                sub.catch_up = CatchUp::Items {
                    from: after(sub.delivered),
                    noticed: through,
                };
            }
            (CatchUp::Items { .. }, Some(last)) if last < through => {
                sub.delivered = sub.delivered.max(last);
                sub.catch_up = CatchUp::Items {
                    from: after(last),
                    noticed: through,
                };
            }
            (CatchUp::Items { .. }, _) => {
                sub.delivered = sub.delivered.max(through);
                // Re-arm before looking for commits beyond this interval.
                if let Some(subscriber) = &sub.subscriber {
                    subscriber.lagged.store(false, Ordering::Release);
                }
                sub.catch_up = CatchUp::Tail;
            }
            (CatchUp::Tail, Some(_)) => {
                if let Some(subscriber) = &sub.subscriber {
                    subscriber.lagged.store(true, Ordering::Release);
                }
                sub.catch_up = CatchUp::Notices {
                    from: after(sub.delivered),
                    through: None,
                };
            }
            (CatchUp::Tail, None) | (CatchUp::Live, _) => {
                sub.page_budget = DeliveryBudget::default();
                sub.catch_up = CatchUp::Live;
            }
        }
        if let Some(seq) = removed_at
            && seq <= sub.delivered
        {
            sub.subscriber = None;
        }
        Ok(())
    }
}

/// The last position a space log can hold: the stores keep positions as signed 64-bit
/// integers.
const LAST_SEQ: u64 = i64::MAX as u64;

/// A cursor is client input: nothing can be sequenced after the last position, so a cursor at
/// or past it is outside the sequence domain (`malformed`), never a wrapped or failed read.
fn check_cursor(after: Seq) -> BrokerResult<()> {
    if after.0 >= LAST_SEQ {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    Ok(())
}

/// The position after `seq` (saturating: nothing is sequenced past the last position).
fn after(seq: Seq) -> Seq {
    Seq(seq.0.saturating_add(1))
}

/// Whether `record` at `seq` ends the stay `recipient` follows. A readmission ends one too, and begins
/// the next, which the device subscribes to once it took its Welcome (§4.6).
fn ends_stay(record: &LogRecord, seq: Seq, recipient: Recipient) -> bool {
    seq > recipient.joined_at
        && matches!(record, LogRecord::Commit(c) if c.removes.contains(&recipient.slot))
}

/// The response to a request frame: the frames to send back (each carrying the request's
/// `corr`).
pub(crate) async fn dispatch<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    router: &Router,
    session: &Arc<Session>,
    frame: Frame,
    progress: Option<crate::lanes::Progress>,
    upstream: Option<crate::federation::VisibilityReport>,
) -> Vec<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let corr = frame.corr;
    let closed = |reason| {
        let close = close_frame(reason).map(|mut close| {
            close.corr = corr;
            close
        });
        close.into_iter().collect()
    };
    if let Some(reason) = session.ended(shared.now()) {
        // The session ended before this request: nothing runs on it.
        return closed(reason);
    }
    let sequenced = is_sequenced(frame.cap.as_str(), &frame.op);
    // Whoever took the request finishes it, whatever becomes of the session. Only a read is over with
    // it. The connection still ends with the reason.
    let read = is_read(frame.cap.as_str(), &frame.op);
    let interrupted = |reason| match read {
        true => BrokerError::refused(reason),
        false => unanswered(),
    };
    // Session validation is independent of the identifier.
    let query = only_asks(frame.cap.as_str(), &frame.op);
    let hard_limit = tokio::time::Instant::now() + crate::federation::ANSWER_WAIT + PEER_FLOOR;
    let span = rtk_env::log::Span::begin(
        rtk_env::log::Step::Broker,
        query.then_some(crate::federation::ANSWER_WAIT + PEER_FLOOR),
    );
    let current = session.current(shared, read);
    let current = if query {
        tokio::time::timeout_at(hard_limit, current)
            .await
            .unwrap_or_else(|_| Err(BrokerError::refused(Outcome::TargetUnavailable)))
    } else {
        current.await
    };
    let started = tokio::time::Instant::now();
    let partners =
        session.origin.is_none() && shared.federation.as_ref().is_some_and(|f| f.has_partners());
    // No timer may abandon a write or a subscription. Cursor reads bound the
    // local membership lookup separately so a large authorized page can finish.
    let asked = match query {
        true => spaces_of(&frame),
        false => None,
    };
    let lookup = asked.is_some();
    let asked = asked.unwrap_or_default();
    let visibility = Visibility {
        confirmed: (lookup || partners || upstream.is_some()).then(Arc::default),
        upstream,
        // A roster can establish access to space-wide information, including
        // bridge status. It cannot establish ownership of a webhook or notify
        // registration, or access to another principal's journal.
        members_suffice: matches!(
            frame.op.as_str(),
            "endpoint.feeds"
                | "burn.sync"
                | crate::burn_feed::CLOSED
                | wire::ops::READMITTERS_READ
                | wire::ops::BRIDGE_HANDOFF_READ
                | wire::ops::BRIDGE_GET
                | wire::ops::APPROVAL_CONSUMPTION
                | "sequencer.key"
        ),
    };
    let mut held = Held {
        visibility: &visibility,
        progress,
        abroad: partners
            && matches!(
                (frame.cap.as_str(), frame.op.as_str()),
                (
                    caps::SIGNATURE_BINDING,
                    core_ops::SESSION_RESUME | core_ops::RECEIPTS
                ) | (AUTHORITY_CAP, wire::ops::IDENTITY_LOG)
            ),
        refused: false,
        batches: 1,
        local_deadline: started + LOOKUP_ROUND,
    };
    // A cold actor may need to replay its journal before it can answer.
    // Give local reads a full lookup round and hold misses for that same window.
    let local_window = if lookup || frame.is::<SessionResume>() {
        LOOKUP_ROUND
    } else {
        NOT_FOUND_FLOOR
    };
    let budget = if partners { PEER_FLOOR } else { local_window };
    // The home server of a proxied device holds the answer for its whole window, and waits one
    // round for this one. A miss held here for a round would reach it too late to count as one.
    let local_window = if session.origin.is_some() {
        NOT_FOUND_FLOOR
    } else {
        local_window
    };
    let grouped = frame.is::<SessionResume>() || frame.is::<Receipts>();
    let cursor = frame.is::<CursorRead>();
    // Make the over-limit decision before membership, routing or storage.
    // Successful history pages and head-only previews cost no allowance.
    let refund = if cursor && current.is_ok() {
        let Some(refund) = shared
            .limiter
            .reserve_cursor(session, &shared.rates, shared.now())
        else {
            let wait = shared
                .rates
                .refused_cursors
                .per_ms
                .max(shared.rates.refused_cursors_per_session.per_ms);
            let mut answer = refusal(&BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(wait),
            });
            answer.corr = corr;
            span.finish(Some(&Outcome::Overloaded));
            return vec![answer];
        };
        Some(refund)
    } else {
        None
    };
    let single = if visibility.upstream.is_some() {
        spaces_of(&frame).and_then(|spaces| match spaces.as_slice() {
            [space] => Some(*space),
            _ => None,
        })
    } else {
        None
    };
    let result = if let Err(error) = current {
        Err(error)
    } else if shared.journals.mode() == crate::journal::ServingMode::FailClosed && !read {
        // Fail-closed (§19 step 3): cursor reads only. Nothing is dispatched, admitted,
        // forwarded, registered or handed to a service.
        Err(BrokerError::refused(shared.journals.restore_refusal()))
    } else {
        let remaining = std::time::Duration::from_millis(
            session.expires.saturating_since(shared.now()).as_millis(),
        );
        tokio::select! {
            // Give a completed self-revocation its acknowledgment before reporting closure.
            biased;
            result = dispatch_inner(shared, sessions, router, session, frame, &mut held) => result,
            () = tokio::time::sleep_until(hard_limit), if query => {
                Err(BrokerError::refused(Outcome::TargetUnavailable))
            }
            stranger = overdue(shared, &session.caller, asked, &visibility, started, started + budget),
                if lookup =>
            {
                Err(if stranger && !partners {
                    BrokerError::not_found()
                } else {
                    BrokerError::refused(Outcome::TargetUnavailable)
                })
            }
            () = tokio::time::sleep(answer_wait()), if !grouped => {
                // An admitted write still belongs to its actor or journal
                // owner. Losing its reply is not evidence of rejection.
                Err(if query || read { BrokerError::refused(Outcome::TargetUnavailable) } else { unanswered() })
            }
            () = session.closer.closed() => {
                Err(interrupted(session.closer.reason().unwrap_or(Outcome::Failed)))
            }
            () = tokio::time::sleep(remaining) => {
                session.closer.close(Outcome::TimedOut);
                Err(interrupted(Outcome::TimedOut))
            }
        }
    };
    // The member may know this space even if the particular object is absent.
    // Do not let the availability of unrelated peers change that answer.
    if matches!(&result, Err(BrokerError::Refused(Outcome::NotFound)))
        && !visibility.known()
        && let Some(space) = single
        && matches!(
            tokio::time::timeout(
                NOT_FOUND_FLOOR,
                crate::endpoint_feeds::is_member(shared, space, &session.caller)
            )
            .await,
            Ok(Ok(true))
        )
    {
        visibility.confirm();
    }
    let outcome = result.as_ref().err().map(rtk_types::HasOutcome::outcome);
    if let Some(outcome) = &outcome {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Broker,
            "broker did not admit or complete the frame",
            read,
            sequenced,
            outcome
        );
    }
    span.finish(outcome.as_ref());
    if let Some(refund) = refund
        && let Ok(frames) = &result
        && frames.last().is_some_and(Frame::is::<CursorEnd>)
    {
        refund();
    }
    if sequenced
        && let Err(BrokerError::Refused(outcome)) = &result
        && session.closer.reason().as_ref() == Some(outcome)
    {
        // It was not begun because the session had ended. That is no word about the message.
        return closed(outcome.clone());
    }
    // The request shape fixes the release before any verdict. A mixed
    // resume's retry response must hide its refused cursors too.
    let window = if partners && held.abroad {
        PEER_FLOOR
    } else {
        local_window
    } * held.batches;
    let hidden = held.refused
        || match &result {
            Err(error) => refusal_floor(error, window).is_some(),
            Ok(frames) => frames.iter().any(|frame| {
                frame.open::<Refused>().is_ok_and(|answer| {
                    refusal_floor(&BrokerError::refused(answer.outcome), window).is_some()
                })
            }),
        };
    // Refuse missing and private spaces alike while a peer is saturated.
    let saturated = partners && held.abroad && session.peer_slots.full();
    if hidden || (saturated && matches!(&result, Err(BrokerError::Overloaded { .. }))) {
        hold_refusal(started + window).await;
    }
    let mut frames = match result {
        Ok(frames) => frames,
        Err(error) => vec![refusal(&error)],
    };
    for response in &mut frames {
        if saturated
            && response
                .open::<Refused>()
                .is_ok_and(|f| f.outcome == Outcome::NotFound)
        {
            *response = refusal(&crate::lanes::overloaded(&shared.limits));
        }
        response.corr = corr;
    }
    frames
}

/// Positive evidence from the handler, including the bridge actor. This
/// never authorizes a read. Only overdue uses it, to retire its deadline.
#[derive(Clone, Default)]
pub(crate) struct Visibility {
    confirmed: Option<Arc<AtomicBool>>,
    upstream: Option<crate::federation::VisibilityReport>,
    members_suffice: bool,
}

impl Visibility {
    pub(crate) fn relaying(report: crate::federation::VisibilityReport) -> Self {
        Self {
            confirmed: Some(Arc::default()),
            upstream: Some(report),
            members_suffice: false,
        }
    }

    pub(crate) fn confirm(&self) {
        if let Some(known) = &self.confirmed
            && !known.swap(true, Ordering::Relaxed)
        {
            if let Some(upstream) = &self.upstream {
                upstream.send();
            }
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Broker,
                "access established for this request, keeping the full answer window"
            );
        }
    }

    pub(crate) async fn established(&self) {
        self.confirm();
        rtk_env::failpoints::rendezvous("broker.visible").await;
    }

    fn known(&self) -> bool {
        self.confirmed
            .as_ref()
            .is_some_and(|v| v.load(Ordering::Relaxed))
    }
}

/// Bound only unresolved visibility. Resolves to whether the roster shows a stranger. A positive
/// decision retires this privacy timer. The hard limit in dispatch remains in force.
async fn overdue<P, J>(
    shared: &Shared<P, J>,
    caller: &Caller,
    spaces: Vec<SpaceId>,
    visibility: &Visibility,
    started: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> bool
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let hanging = std::future::pending();
    // Most answers are there before this is worth asking.
    tokio::time::sleep_until(started + NOT_FOUND_FLOOR).await;
    let mut asked = futures::stream::iter(spaces)
        .map(|space| crate::endpoint_feeds::is_member(shared, space, caller))
        .buffer_unordered(RESUMES);
    let member = async {
        rtk_env::failpoints::rendezvous("broker.visibility_roster").await;
        if visibility.known() {
            return Some(true);
        }
        let mut unknown = false;
        while let Some(member) = asked.next().await {
            match member {
                Ok(true) => {}
                Ok(false) => return Some(false),
                Err(_) => unknown = true,
            }
        }
        (!unknown).then_some(true)
    };
    let member = tokio::time::timeout_at(deadline, member).await;
    if visibility.members_suffice && matches!(member, Ok(Some(true))) {
        visibility.confirm();
        return hanging.await;
    }
    tokio::time::sleep_until(deadline).await;
    if visibility.known() {
        return hanging.await;
    }
    matches!(member, Ok(Some(false)))
}

/// Every answer that says no more than not-found is held until at least this long after the request
/// arrived, so its timing does not tell an unknown identifier from a private one (§13.9). While a
/// peer is away that answer is `target-unavailable` ([`unless_elsewhere`]).
pub(crate) const NOT_FOUND_FLOOR: std::time::Duration = std::time::Duration::from_millis(25);

/// One round each for location, a read and confirmation of a miss. Use
/// the same budget for a cache hit, a local space and a peer that stays silent.
const LOOKUP_ROUND: std::time::Duration = std::time::Duration::from_millis(250);
const PEER_FLOOR: std::time::Duration = std::time::Duration::from_millis(800);

/// Bound local waits just as we bound waits for a partner (§15.2).
fn answer_wait() -> std::time::Duration {
    if rtk_env::failpoint!("broker.short_answer_wait").is_err() {
        std::time::Duration::from_secs(1)
    } else {
        crate::federation::ANSWER_WAIT
    }
}

/// Spaces one resume or receipt batch asks for at once.
const RESUMES: usize = 32;

/// What the time of an answer must not tell (§13.9).
struct Held<'a> {
    visibility: &'a Visibility,
    progress: Option<crate::lanes::Progress>,
    local_deadline: tokio::time::Instant,
    /// The number of bounded groups the client asked for, including local spaces.
    batches: u32,
    /// Whether the request may take a question to a peer.
    abroad: bool,
    /// Whether some of what was asked was refused, although the answer does not say so.
    refused: bool,
}

/// Earliest reply offset for a private or absent identifier (§13.9).
pub fn refusal_floor(
    error: &BrokerError,
    elapsed: std::time::Duration,
) -> Option<std::time::Duration> {
    matches!(
        error,
        BrokerError::Refused(Outcome::NotFound | Outcome::TargetUnavailable)
    )
    .then_some(elapsed.max(NOT_FOUND_FLOOR))
}

/// How long after its floor a refusal leaves: longer than a Tokio timer runs late (under 2 ms).
const REFUSAL_ALIGNMENT: std::time::Duration = std::time::Duration::from_millis(3);

// Reserve a queue slot through completion, even if the connection goes away.
// Excess waiters stay on their bounded connection tasks, never on a second timer.
const HOLD_CAPACITY: usize = 64;
static HOLD_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(HOLD_CAPACITY);
// Separate from the workers verifying signatures.
static REFUSAL_HOLD: std::sync::LazyLock<Option<rtk_crypto::ComputePool>> =
    std::sync::LazyLock::new(|| {
        let threads = std::num::NonZeroUsize::new(8)?;
        let waiting = std::num::NonZeroUsize::new(HOLD_CAPACITY)?;
        rtk_crypto::ComputePool::new(threads, waiting).ok()
    });

/// Hold a not-found answer until a fixed instant after `floor` (§13.9).
///
/// A Tokio timer alone does not hide the work before it. The runtime parks for whole
/// milliseconds counted from when it went idle, so the timer fires at the sub-millisecond phase
/// at which the lookup ended: loading an unknown space and asking the actor of a private one
/// stay apart. The last stretch therefore sleeps on a thread, to the exact instant.
/// Only a failure of the thread pool needs the runtime timer as a fallback.
pub async fn hold_refusal(floor: tokio::time::Instant) {
    tokio::time::sleep_until(floor).await;
    let release = floor + REFUSAL_ALIGNMENT;
    if release <= tokio::time::Instant::now() {
        return;
    }
    let slot = HOLD_SLOTS.acquire().await;
    // Those threads know the system's clock, not the runtime's.
    let until =
        std::time::Instant::now() + release.saturating_duration_since(tokio::time::Instant::now());
    let held = REFUSAL_HOLD.as_ref().and_then(|pool| {
        pool.submit(move || {
            let _slot = slot;
            std::thread::sleep(until.saturating_duration_since(std::time::Instant::now()));
        })
        .ok()
    });
    let slept = match held {
        Some(held) => held.await.is_ok(),
        None => false,
    };
    if !slept {
        tokio::time::sleep_until(release).await;
    }
}

/// The frame refusing a request with `error`'s outcome (`overloaded` carries its retry delay).
pub fn refusal(error: &BrokerError) -> Frame {
    let frame = match error {
        BrokerError::Overloaded { retry_after } => Frame::wrap(
            0,
            &Overloaded {
                retry_after: *retry_after,
            },
        ),
        other => Frame::wrap(
            0,
            &Refused {
                outcome: other.outcome(),
            },
        ),
    };
    // Encoding a refusal of fixed shape under a constant, valid capability cannot fail.
    frame.expect("refusal frames always encode")
}

/// Submit a command to `space` at once, and wait for its answer. The command is not kept in what
/// waits: a dispatch has one such future for every operation, and together they would fill a
/// worker thread's stack.
pub(crate) fn ask<T, B>(
    shared_retry: DurationMs,
    space: crate::space::SpaceHandle,
    build: B,
) -> impl Future<Output = BrokerResult<T>> + use<T, B>
where
    B: FnOnce(oneshot::Sender<BrokerResult<T>>) -> Command,
{
    let (reply, response) = oneshot::channel();
    let command = build(reply);
    // A closed mailbox proves non-delivery. Once admitted, only a query
    // can safely treat the actor's disappearance as unavailability.
    let inner = match &command {
        Command::Session { command, .. } => command.as_ref(),
        other => other,
    };
    let query = matches!(
        inner,
        Command::Member { .. }
            | Command::MemberTransport {
                operation: crate::member_hook::Operation::Cursor(_),
                ..
            }
            | Command::Rights { .. }
            | Command::Reading { .. }
            | Command::Readmitters { .. }
            | Command::BridgeHandoffs { .. }
            | Command::JoinCard { .. }
    );
    let submitted = space.submit(command, shared_retry);
    async move {
        submitted?;
        response.await.map_err(|_| {
            if query {
                BrokerError::refused(Outcome::TargetUnavailable)
            } else {
                unanswered()
            }
        })?
    }
}

pub(crate) async fn delivery_allowed<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    seqs: Vec<Seq>,
    recipient: Recipient,
) -> BrokerResult<Vec<ViewClass>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (reply, response) = oneshot::channel();
    let handle = handle(shared, space);
    // One bounded batch per space. Internal fan-out waits for the bounded
    // mailbox instead of closing an otherwise healthy sender under pressure.
    tokio::select! {
        () = shared.cancel.cancelled() => Err(BrokerError::refused(Outcome::TargetUnavailable)),
        result = async {
            handle.submit_wait(Command::Deliver { seqs, recipient, reply }).await;
            rtk_env::failpoints::rendezvous("broker.delivery_queued").await;
            response.await.map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?
        } => result,
    }
}

fn ask_session<T, B>(
    session: &Arc<Session>,
    retry: DurationMs,
    space: crate::space::SpaceHandle,
    build: B,
) -> impl Future<Output = BrokerResult<T>> + use<T, B>
where
    B: FnOnce(oneshot::Sender<BrokerResult<T>>) -> Command,
{
    let closer = session.closer.clone();
    let expires = session.expires;
    ask(retry, space, move |reply| Command::Session {
        closer,
        expires,
        command: Box::new(build(reply)),
    })
}

/// Hand the actor a message or a commit to sequence. An actor that ends without answering, as when
/// the broker shuts down, may have stored it.
async fn sequence<T>(
    session: &Arc<Session>,
    retry: DurationMs,
    space: crate::space::SpaceHandle,
    build: impl FnOnce(oneshot::Sender<BrokerResult<T>>) -> Command,
) -> BrokerResult<T> {
    let (reply, response) = oneshot::channel();
    let command = Command::Session {
        closer: session.closer.clone(),
        expires: session.expires,
        command: Box::new(build(reply)),
    };
    space.submit(command, retry).map_err(|error| match error {
        // The actor just ended. That says nothing about an earlier try of the same bytes.
        BrokerError::Refused(_) => unanswered(),
        error => error,
    })?;
    response.await.map_err(|_| unanswered())?
}

/// The home broker authenticates the presenting session, including before a
/// forward. A peer's internal session stands for that home, not the end device.
async fn presenting_session<P, J>(
    shared: &Shared<P, J>,
    session: &Session,
    header: &rtk_proto::PublicHeader,
) -> BrokerResult<()> {
    if session.origin.is_some() || header.kind != rtk_types::Kind::Request {
        return Ok(());
    }
    let Some(reference) = header
        .capability_ref
        .as_ref()
        .filter(|r| r.has_presentation())
    else {
        return Ok(());
    };
    let reference = reference.clone();
    let device = header.sender_device;
    let key = session.session_key;
    run_compute(shared, move || {
        if matches!(reference.presentation(device), Ok(Some((holder, _))) if holder == key) {
            Ok(())
        } else {
            Err(BrokerError::refused(Outcome::PolicyDenied))
        }
    })
    .await
}

/// A guest must never block its space actor. Other subscriptions may
/// need that actor to authorize an earlier frame in the same delivery page.
async fn send_message<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Arc<Session>,
    caller: Caller,
    message: SendMessage,
    parent: Option<rtk_delivery::ParentAncestry>,
    bundled: bool,
) -> BrokerResult<rtk_proto::SendAccepted>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use crate::space::{Prepared, SendReply};
    let retry = DurationMs::from_millis(shared.limits.retry_after_ms);
    let header = &message.header.statement;
    let space = handle(shared, header.space);
    if let Err(error) = presenting_session(shared, session, header).await {
        // A reply can have been lost before reconnecting. A fresh session may
        // recover an identical acceptance, but the preview never commits a send.
        return match sequence(session, retry, space, |reply| Command::Send {
            caller,
            message: Box::new(message),
            parent,
            bundled,
            decision: None,
            reply,
        })
        .await?
        {
            SendReply::Accepted(accepted) => Ok(*accepted),
            SendReply::Preview | SendReply::Changed(_) => Err(error),
        };
    }
    let _evaluation;
    let decision = if let Some(policy) = shared.metadata.as_ref().filter(|p| p.covers(header.space))
    {
        // Even if busy, check membership and prior acceptance before
        // returning overload. A non-member learns nothing about traffic.
        let reservation = space.evaluation.try_lock();
        let prior = sequence(session, retry, space.clone(), |reply| Command::Send {
            caller: caller.clone(),
            message: Box::new(message.clone()),
            parent,
            bundled,
            decision: None,
            reply,
        })
        .await?;
        if let SendReply::Accepted(accepted) = prior {
            return Ok(*accepted);
        }
        _evaluation = reservation.map_err(|_| BrokerError::Overloaded { retry_after: retry })?;
        policy.decide(header.clone()).await?
    } else {
        crate::metadata::Decision::default()
    };
    let mut message = message;
    for _ in 0..3 {
        let roster = space.roster.borrow().clone();
        let targets = message.header.statement.audience.clone();
        let sender = roster.slot(caller.principal, caller.device);
        rtk_env::failpoints::rendezvous("broker.prepare_recipients").await;
        let prepared = run_compute(shared, move || {
            Prepared::new(roster.clone(), sender, &targets)
        })
        .await?;
        match sequence(session, retry, space.clone(), |reply| Command::Send {
            caller: caller.clone(),
            message: Box::new(message),
            parent,
            bundled,
            decision: Some((decision, prepared)),
            reply,
        })
        .await?
        {
            SendReply::Accepted(accepted) => return Ok(*accepted),
            SendReply::Changed(original) => message = *original,
            SendReply::Preview => return Err(unanswered()),
        }
    }
    Err(BrokerError::Overloaded { retry_after: retry })
}

/// The answer to a request that may have taken effect without anybody hearing of it (§10.1, §19). It is
/// no refusal: a device sends the same message or commit again and gets the first answer.
pub(crate) fn unanswered() -> BrokerError {
    BrokerError::refused(Outcome::OutcomeUnknown { reason: None })
}

/// Whether the request carries a message or a commit. The device signed it once, and gives it up
/// when it is refused.
pub(crate) fn is_sequenced(cap: &str, op: &str) -> bool {
    cap == caps::SIGNATURE_BINDING
        && matches!(
            op,
            core_ops::SEND
                | wire::ops::SEND_RELAYED
                | wire::ops::SEND_CHILD
                | wire::ops::COMMIT
                | wire::ops::COMMIT_RELAYED
        )
}

async fn dispatch_inner<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    router: &Router,
    session: &Arc<Session>,
    frame: Frame,
    held: &mut Held<'_>,
) -> BrokerResult<Vec<Frame>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !shared.appointed.is_empty() {
        // A replacement serves only the conversations it was appointed to, including
        // the compound frames that the ordinary dispatcher splits by space. The device
        // established its place in one of them. Every other needs the same proof.
        let mut spaces = BTreeSet::new();
        let mut within = |space: SpaceId| {
            spaces.insert(space);
            shared.appointed.contains(&space)
        };
        let allowed = match (frame.cap.as_str(), frame.op.as_str()) {
            (caps::SIGNATURE_BINDING, core_ops::SESSION_CLOSE | wire::ops::PUSH_REGISTER) => true,
            (caps::SIGNATURE_BINDING, core_ops::SESSION_RESUME) => frame
                .open::<SessionResume>()?
                .cursors
                .iter()
                .all(|c| within(c.space)),
            (caps::SIGNATURE_BINDING, core_ops::RECEIPTS) => {
                frame.open::<Receipts>()?.receipts.iter().all(|r| {
                    matches!(
                        r.statement.subject(),
                        rtk_proto::ReceiptSubject::Message(m) if within(m.space)
                    )
                })
            }
            // Whoever holds a copy may ask about its original, here or at a listed replacement.
            (AUTHORITY_CAP, wire::ops::CHECK_PROJECTION)
                if !shared.sources.is_empty() || shared.appointed.len() > 1 =>
            {
                true
            }
            _ => spaces_of(&frame)
                .is_some_and(|ids| !ids.is_empty() && ids.iter().all(|s| within(*s))),
        };
        if !allowed {
            let archive = shared
                .archive
                .iter()
                .find(|archive| archive_request(&frame, archive.space))
                .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?;
            // The authenticated session already checked the appointed
            // device. Require continuing membership as well as the source
            // checks in the ordinary burn, view and blob handlers below.
            member_of(shared, &session.caller, archive.group).await?;
            spaces = BTreeSet::from([archive.group]);
        }
        if shared.appointed.len() > 1 {
            let caller = &session.caller;
            for space in spaces {
                crate::succession::check_member(shared, space, &caller.certificate, caller.org)
                    .await?;
            }
        }
    }
    let mut caller = session.caller.clone();
    let cap = frame.cap.as_str().to_owned();
    let op = frame.op.clone();
    // A committed status change can outlive an interrupted post-commit session close. Always
    // derive restrictions again at the action boundary, including non-space services.
    // Grouped requests have individual answer deadlines after this
    // shared preflight, so bound the preflight itself as well.
    match tokio::time::timeout(
        answer_wait(),
        shared.probationary(caller.org, caller.principal),
    )
    .await
    .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?
    {
        Ok(current) => {
            caller.probationary = current
                || (session.origin.is_some() && session.probationary.load(Ordering::Acquire))
        }
        Err(_) if is_read(&cap, &op) => {} // Recovery cursor reads do not exercise these rights.
        Err(error) => return Err(error),
    }
    // Check here too, before forwarding to a proxy that did not see the
    // initiating device's negotiation. Relays cannot upgrade a sender.
    if cap == caps::SIGNATURE_BINDING
        && !session
            .selection
            .ids
            .iter()
            .any(|id| id.as_str() == rtk_types::capabilities::FILE_USE)
    {
        let uses_files = match op.as_str() {
            core_ops::SEND => frame
                .open::<SendMessage>()?
                .header
                .statement
                .file_commitment
                .is_some(),
            wire::ops::SEND_CHILD => frame
                .open::<wire::ChildSend>()?
                .message
                .header
                .statement
                .file_commitment
                .is_some(),
            wire::ops::SEND_RELAYED => frame
                .open::<wire::RelayedSend>()?
                .message
                .statement
                .header
                .statement
                .file_commitment
                .is_some(),
            _ => false,
        };
        if uses_files {
            return Err(BrokerError::refused(Outcome::CapabilityAbsent));
        }
    }
    // A request for a space a peer sequences goes toward that peer (§18.1, §18.7); a proxied
    // session's requests are never forwarded again (forwarding brokers relay below sessions).
    let local = match remote_target(shared, session, &frame, &mut held.abroad).await? {
        Some((Reach::Peer(peer), space)) => {
            if cap == AUTHORITY_CAP && op == wire::ops::BURN {
                let burn: wire::BurnSubmit = frame.open()?;
                crate::identity::check_burn_key(shared, &caller, &burn.request, shared.now())
                    .await?;
            }
            if crate::partner_hook::kept_at_home(&cap, &op) {
                let place = crate::partner_hook::Place::abroad(shared, space)?;
                return crate::partner_hook::request(shared, &caller, place, &frame).await;
            }
            let ended = match cap == AUTHORITY_CAP && op == wire::ops::WEBHOOK_REMOVE {
                true => Some(frame.open::<wire::WebhookRemove>()?.registration),
                false => None,
            };
            let answers = forward(
                shared,
                peer,
                space,
                session,
                frame,
                caller.probationary,
                Some(held.visibility),
            )
            .await?;
            if let Some(id) = ended
                && answers.iter().any(Frame::is::<wire::WebhookRemoved>)
            {
                crate::partner_hook::removed(shared, &caller, space, id).await?;
            }
            return Ok(answers);
        }
        Some((Reach::Here, space)) => Some((caller.clone(), space)),
        Some((Reach::Nowhere, _)) | None => None,
    };
    // Asking the peers may have taken a whole round.
    held.local_deadline = tokio::time::Instant::now() + LOOKUP_ROUND;
    // Keep the two large dispatch tables out of the per-connection future. Only the
    // selected table is allocated, and its poll frame excludes the other table.
    let result = if frame.cap.as_str() == AUTHORITY_CAP {
        Box::pin(dispatch_authority(
            shared,
            sessions,
            session,
            caller,
            held.visibility,
            frame,
        ))
        .await
    } else {
        Box::pin(dispatch_here(
            shared, sessions, router, session, caller, frame, held,
        ))
        .await
    };
    match local {
        Some((asker, space)) => unless_elsewhere(shared, session, &asker, space, result).await,
        None => result,
    }
}

/// Answer a request at this broker.
async fn dispatch_here<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    router: &Router,
    session: &Arc<Session>,
    caller: Caller,
    frame: Frame,
    held: &mut Held<'_>,
) -> BrokerResult<Vec<Frame>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let retry = DurationMs::from_millis(shared.limits.retry_after_ms);
    let cap = frame.cap.as_str().to_owned();
    let op = frame.op.clone();
    match (cap.as_str(), op.as_str()) {
        (rtk_types::capabilities::FILE_USE, "file.read") => {
            if !session.selection.contains(&frame.cap) {
                return Err(BrokerError::refused(Outcome::CapabilityAbsent));
            }
            let request: crate::sequencer_key::FileRead = frame.open()?;
            let result = ask_session(session, retry, handle(shared, request.get.space), |reply| {
                Command::FileRead {
                    caller,
                    request: Box::new(request),
                    visibility: held.visibility.clone(),
                    reply,
                }
            })
            .await?;
            Ok(vec![Frame::wrap(0, &result)?])
        }
        (rtk_types::capabilities::FILE_USE, "sequencer.key") => {
            if !session.selection.contains(&frame.cap) {
                return Err(BrokerError::refused(Outcome::CapabilityAbsent));
            }
            let request: crate::sequencer_key::KeyRequest = frame.open()?;
            let key = ask_session(session, retry, handle(shared, request.space), |reply| {
                Command::FileKey { caller, reply }
            })
            .await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: Some(wire::encode(&key)?),
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, "request.force-close") => {
            let change: crate::request_control::ForceClose = frame.open()?;
            let space = handle(shared, change.space);
            let result = ask_session(session, retry, space, |reply| Command::ForceClose {
                caller,
                change,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &result)?])
        }
        (caps::SIGNATURE_BINDING, "floor.change") => {
            let change: crate::floor::FloorChange = frame.open()?;
            let space = handle(shared, change.space);
            let result = ask_session(session, retry, space, |reply| Command::Floor {
                caller,
                change,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &result)?])
        }
        (caps::SIGNATURE_BINDING, "quorum.watch") => {
            let watch: crate::quorum::QuorumWatch = frame.open()?;
            let space = handle(shared, watch.space);
            let result = ask_session(session, retry, space, |reply| Command::Quorum {
                caller,
                watch,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &result)?])
        }
        (caps::SIGNATURE_BINDING, "endpoint.evidence") => Ok(vec![
            crate::endpoint_evidence::handle(shared, &caller, &frame, held.visibility).await?,
        ]),
        (caps::SIGNATURE_BINDING, crate::endpoint_evidence::EVIDENCE_GAP) => Ok(vec![
            crate::endpoint_evidence::gap(shared, &caller, &frame).await?,
        ]),
        (caps::SIGNATURE_BINDING, "endpoint.feeds" | crate::endpoint_feeds::SPACE_FEEDS) => {
            Ok(vec![
                crate::endpoint_feeds::handle(shared, &caller, &frame, held.visibility).await?,
            ])
        }
        (caps::SIGNATURE_BINDING, "burn.sync" | crate::burn_feed::CLOSED) => Ok(vec![
            crate::burn_feed::handle(shared, &caller, &frame, held.visibility).await?,
        ]),
        (caps::SIGNATURE_BINDING, crate::report_tag::CHECK) => Ok(vec![
            crate::report_tag::handle(shared, &caller, &frame).await?,
        ]),
        (caps::SIGNATURE_BINDING, crate::cut::VOUCHED) => {
            Ok(vec![crate::cut::handle(shared, &caller, &frame).await?])
        }
        (
            caps::SIGNATURE_BINDING,
            crate::read_claim::READ_CLAIM | crate::read_claim::CLAIM_WITH_EVIDENCE,
        ) => Ok(vec![
            crate::read_claim::handle(shared, &caller, &frame).await?,
        ]),
        (caps::SIGNATURE_BINDING, crate::succession::fresh::SETTLE) => {
            let request = wire::decode(&frame.body)?;
            let proof = crate::succession::switch::settle(shared, &caller, request).await?;
            Ok(vec![Frame {
                body: wire::encode(&proof)?,
                ..frame
            }])
        }
        (caps::SIGNATURE_BINDING, crate::succession::INSTALLED) => {
            let space = wire::decode(&frame.body)?;
            member_of(shared, &caller, space).await?;
            let proof = crate::succession::proof(shared, space).await?;
            Ok(vec![Frame {
                body: wire::encode(&proof)?,
                ..frame
            }])
        }
        (caps::SIGNATURE_BINDING, crate::succession::KEYS) => {
            let space = wire::decode(&frame.body)?;
            member_of(shared, &caller, space).await?;
            Ok(vec![Frame {
                body: crate::KeyNews::of(shared)?,
                ..frame
            }])
        }
        (caps::SIGNATURE_BINDING, crate::succession::FILES) => {
            let space = wire::decode(&frame.body)?;
            member_of(shared, &caller, space).await?;
            let lost = crate::succession::lost_files(shared, space).await?;
            Ok(vec![Frame {
                body: wire::encode(&lost)?,
                ..frame
            }])
        }
        (
            caps::SIGNATURE_BINDING,
            "endpoint.register"
            | "endpoint.startup"
            | crate::endpoint_state::REJOIN_POINT
            | "endpoint.checkpoint"
            | crate::endpoint_state::OBSERVE_SPACE,
        ) => Ok(vec![
            crate::endpoint_state::handle(shared, &caller, &frame).await?,
        ]),
        (caps::SIGNATURE_BINDING, wire::ops::BUDGET_SETTLE) => {
            let settle: wire::BudgetSettle = frame.open()?;
            let space = handle(shared, settle.space);
            let result = ask_session(session, retry, space, |reply| Command::BudgetSettle {
                caller,
                settle,
                approvals_through: None,
                approvals: None,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &result)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::APPROVED_BUDGET_SETTLE) => {
            let approved: wire::ApprovedBudgetSettle = frame.open()?;
            let space = handle(shared, approved.operation.space);
            let result = ask_session(session, retry, space, |reply| Command::BudgetSettle {
                caller,
                settle: approved.operation,
                approvals_through: approved.approvals_through,
                approvals: Some(approved.approvals),
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &result)?])
        }
        (
            caps::SIGNATURE_BINDING,
            core_ops::SEND | wire::ops::SEND_RELAYED | wire::ops::SEND_CHILD,
        ) => {
            let bundled = frame.is::<wire::RelayedSend>();
            let (caller, mut message) = if bundled {
                let relayed: wire::RelayedSend = frame.open()?;
                // Authenticate the whole send before asking a partner about the device.
                let relayed = run_compute(shared, move || {
                    relayed
                        .message
                        .verify(&relayed.certificate.statement.device_key)
                        .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))?;
                    Ok(relayed.clone())
                })
                .await?;
                let space = relayed.message.statement.header.statement.space;
                let sender = (relayed.certificate, relayed.credential);
                let sender = relayed_sender(shared, sessions, session, space, sender).await?;
                let message = relayed.message.statement;
                (sender, message)
            } else if frame.is::<wire::ChildSend>() {
                let child: wire::ChildSend = frame.open()?;
                let mut message = child.message;
                if message.parent_proof.is_some() {
                    return Err(BrokerError::refused(Outcome::Malformed));
                }
                message.parent_proof = Some(Box::new(child.parent));
                (caller, message)
            } else {
                (caller, frame.open::<SendMessage>()?)
            };
            check_header(shared, &caller, &message.header).await?;
            let parent = match message.parent_proof.take() {
                Some(proof) => {
                    Some(verify_parent(shared, &message.header.statement, *proof).await?)
                }
                None => None,
            };
            crate::endpoint_state::observe(shared, &caller, message.device_generation).await?;
            let accepted = send_message(shared, session, caller, message, parent, bundled).await?;
            Ok(vec![Frame::wrap(0, &accepted)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::SPACE_SEARCH) => {
            let search: wire::SpaceSearch = frame.open()?;
            let found = crate::posts::search(shared, &caller, search, held.visibility).await?;
            Ok(vec![Frame::wrap(0, &found)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::POST_MODERATION) => {
            let moderation: wire::PostModeration = frame.open()?;
            let space = handle(shared, moderation.post.space);
            ask_session(session, retry, space, |reply| Command::ModeratePost {
                caller,
                moderation,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::COMMIT | wire::ops::COMMIT_RELAYED) => {
            let (caller, commit) = if frame.is::<wire::RelayedCommit>() {
                let relayed: wire::RelayedCommit = frame.open()?;
                let relayed = run_compute(shared, move || {
                    relayed
                        .commit
                        .verify(&relayed.certificate.statement.device_key)
                        .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))?;
                    Ok(relayed.clone())
                })
                .await?;
                let space = relayed.commit.statement.header.statement.space;
                let sender = (relayed.certificate, relayed.credential);
                let sender = relayed_sender(shared, sessions, session, space, sender).await?;
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Admission,
                    "a carried membership commit is checked",
                    space,
                    carrier = caller.device,
                    committer = sender.device
                );
                (sender, relayed.commit.statement)
            } else {
                (caller, frame.open::<wire::MembershipCommit>()?)
            };
            let envelope = prepare(shared, &caller, &commit.header, &commit.mls).await?;
            check_consents(shared, &commit).await?;
            crate::endpoint_state::observe(shared, &caller, commit.device_generation).await?;
            use crate::space::CommitReply;
            let id = commit.header.statement.space;
            let submit = |commit, envelope, vouched| {
                sequence(session, retry, handle(shared, id), |reply| {
                    Command::Commit {
                        caller: caller.clone(),
                        commit,
                        envelope,
                        vouched,
                        reply,
                    }
                })
            };
            let accepted =
                match submit(Box::new(commit), envelope, None).await? {
                    CommitReply::Accepted(accepted) => *accepted,
                    CommitReply::AskHomes(commit, envelope) => {
                        let adds = commit.adds.iter().zip(&commit.permissions).map(
                            |(added, permission)| {
                                (permission.statement.org, added.clone(), permission.clone())
                            },
                        );
                        let vouched = {
                            let _place = session.peer_slots.reserve(&shared.limits)?;
                            Vouched::by_homes(shared, session, adds.collect()).await
                        };
                        match submit(commit, envelope, Some(vouched)).await? {
                            CommitReply::Accepted(accepted) => *accepted,
                            CommitReply::AskHomes(..) => {
                                return Err(BrokerError::refused(Outcome::TargetUnavailable));
                            }
                        }
                    }
                };
            Ok(vec![Frame::wrap(0, &accepted)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::SPACE_CREATE) => {
            let create: wire::SpaceCreate = frame.open()?;
            let space = handle(shared, create.space);
            let created = ask_session(session, retry, space, |reply| Command::Create {
                caller,
                create,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &created)?])
        }
        (caps::SIGNATURE_BINDING, core_ops::RECEIPTS) => {
            let receipts: Receipts = frame.open()?;
            let mut by_space: BTreeMap<SpaceId, Vec<Signed<rtk_proto::Receipt>>> = BTreeMap::new();
            for receipt in receipts.receipts {
                if let rtk_proto::ReceiptSubject::Message(reference) = receipt.statement.subject() {
                    by_space.entry(reference.space).or_default().push(receipt);
                } else {
                    return Err(BrokerError::refused(Outcome::Malformed));
                }
            }
            // One space that refuses keeps no receipt from the others. All of them may be sent again, so
            // a refusal that is only for now is the one to hear of.
            let mut refused: Option<BrokerError> = None;
            let taken: Vec<_> = by_space
                .into_iter()
                .map(|(space, receipts)| {
                    take_receipts(shared, session, &caller, frame.corr, space, receipts)
                })
                .collect();
            held.batches = taken.len().div_ceil(RESUMES).max(1) as u32;
            for result in space_answers(taken, unanswered).await {
                if let Err(error) = result {
                    group_failure(&mut refused, error, |prior| {
                        !passes(prior) && !matches!(prior.outcome(), Outcome::OutcomeUnknown { .. })
                    });
                }
            }
            if let Some(error) = refused {
                return Err(error);
            }
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, core_ops::DENIAL) => {
            let denial: Denial = frame.open()?;
            let handle = handle(shared, denial.message.space);
            ask_session(session, retry, handle, |reply| Command::Denied {
                caller,
                denial,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::REPORTS_READ) => {
            let read: wire::ReportsRead = frame.open()?;
            let handle = handle(shared, read.space);
            let kept = ask_session(session, retry, handle, |reply| Command::Reports {
                caller,
                taken: read.taken,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &kept)?])
        }
        (caps::SIGNATURE_BINDING, core_ops::CURSOR_READ) => {
            let read: CursorRead = frame.open()?;
            let selected = session
                .selection
                .ids
                .iter()
                .any(|id| id.as_str() == rtk_types::capabilities::STORE_E1);
            cursor_read(
                shared,
                &caller,
                read,
                selected,
                held,
                wake_joins(&session.selection),
            )
            .await
        }
        (caps::SIGNATURE_BINDING, core_ops::SESSION_RESUME) => {
            let resume: SessionResume = frame.open()?;
            if resume.cursors.len() > SessionResume::MAX_CURSORS {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            held.batches = resume.cursors.len().div_ceil(RESUMES).max(1) as u32;
            let spaces: BTreeSet<_> = resume.cursors.iter().map(|cursor| cursor.space).collect();
            if spaces.len() != resume.cursors.len() {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            // Drain every subscription, even after a refusal. Successes
            // remain live and are idempotent when retried individually.
            let corr = frame.corr;
            let progress = held.progress.as_ref();
            let who = &caller;
            let resumes = resume.cursors.into_iter().map(|cursor| async move {
                let space = cursor.space;
                resume_space(shared, session, who, corr, cursor).await?;
                // A successful subscription is installed. Its next request
                // may run even while siblings still await their actors.
                if let Some(progress) = progress {
                    let _ = progress.send((tokio::task::id(), space)).await;
                }
                Ok(())
            });
            let mut failure = None;
            let mut resumed = false;
            let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
            for result in space_answers(resumes.collect(), unavailable).await {
                match result {
                    Ok(()) => resumed = true,
                    Err(error) => {
                        // A retry delay takes precedence over other failures.
                        // Never let a later miss erase a transient failure.
                        held.refused |= refusal_floor(&error, NOT_FOUND_FLOOR).is_some();
                        group_failure(&mut failure, error, |prior| {
                            matches!(prior, BrokerError::Refused(Outcome::NotFound))
                        });
                    }
                }
            }
            if let Some(error) = failure {
                // A single not-found is final for the SDK. A mixed group
                // instead needs a separate answer for each space (§18.1).
                return Err(if resumed && error.outcome() == Outcome::NotFound {
                    BrokerError::refused(Outcome::TargetUnavailable)
                } else {
                    error
                });
            }
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, core_ops::SESSION_CLOSE) => {
            sessions.end(shared, session);
            Ok(Vec::new())
        }
        (caps::SIGNATURE_BINDING, "space.forwarders.read") => {
            let request: wire::ForwardersRead = frame.open()?;
            // Apply the same current-member check as a policy read.
            ask_session(session, retry, handle(shared, request.space), |reply| {
                Command::CurrentPolicy { caller, reply }
            })
            .await?;
            let mut via = shared
                .federation
                .as_ref()
                .map(|f| f.forwarders(request.space))
                .unwrap_or_default();
            // A partner's people know the operator of a listed server. This one they only reach
            // through their home, so it shows its own statement too (§3.8, §18.4).
            if shared.appointed.contains(&request.space)
                && let Some(federation) = &shared.federation
            {
                via.operators.push(federation.own_statement.clone());
            }
            Ok(vec![Frame::wrap(0, &via)?])
        }
        (caps::SIGNATURE_BINDING, crate::retention_policy::READ) => {
            let request: crate::retention_policy::Read = frame.open()?;
            let current = ask_session(session, retry, handle(shared, request.space), |reply| {
                Command::CurrentPolicy { caller, reply }
            })
            .await?;
            Ok(vec![Frame::wrap(0, &current)?])
        }
        (caps::SIGNATURE_BINDING, "retention.policy") => {
            let signed: Signed<crate::retention_policy::Change> = crate::wire::decode(&frame.body)?;
            let key = caller.key;
            let change = run_compute(shared, move || Ok(signed.verify(&key)?.clone())).await?;
            let space = handle(shared, change.policy.space);
            let ack = ask_session(session, retry, space, |reply| Command::Policy {
                caller,
                change: change.policy,
                retention: Some((change.retention, change.through)),
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::POLICY) => {
            let change: wire::PolicyChange = frame.open()?;
            let space = handle(shared, change.space);
            let ack = ask_session(session, retry, space, |reply| Command::Policy {
                caller,
                change,
                retention: None,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::JOIN_REQUEST) => {
            let request: wire::JoinRequestSubmit = frame.open()?;
            if request.sealed.len() > shared.limits.max_frame_bytes / 2 {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            let space = handle(shared, request.space);
            let accepted = ask_session(session, retry, space, |reply| Command::JoinRequest {
                caller,
                request: request.request,
                sealed: request.sealed,
                response: request.response,
                recipient: request.recipient,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &accepted)?])
        }
        (
            caps::SIGNATURE_BINDING,
            wire::ops::INTRODUCTION_PUBLISH
            | wire::ops::INTRODUCTION_CARD_READ
            | wire::ops::INTRODUCTION_SUBMIT
            | wire::ops::INTRODUCTION_LIST
            | wire::ops::INTRODUCTION_READ,
        ) => Ok(vec![
            crate::introduction::handle(shared, &caller, &frame).await?,
        ]),
        (caps::SIGNATURE_BINDING, wire::ops::INTRODUCTION_ACROSS) => {
            let across: wire::IntroductionAcross = frame.open()?;
            if session.origin.is_some() {
                let answer =
                    crate::introduction::from_peer(shared, &caller, across.request).await?;
                return Ok(vec![answer]);
            }
            across_homes(shared, session, frame, across, caller.probationary).await
        }
        (caps::SIGNATURE_BINDING, wire::ops::BRIDGE_HANDOFF) => {
            let input: wire::BridgeHandoffSubmit = frame.open()?;
            let parts = [&input.invitation, &input.offer, &input.welcome];
            if parts.iter().any(|part| {
                part.as_ref()
                    .is_some_and(|b| b.len() > shared.limits.max_frame_bytes / 2)
            }) || parts.iter().filter(|part| part.is_some()).count() != 1
            {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            // The registration is the authority journal's: only its registrant invites, and
            // only for a bridge attachment that has not been removed.
            let authority = crate::context::authority(shared);
            match authority
                .registration_owner(input.space, input.registration)
                .await?
            {
                Some((owner, rtk_proto::RegistrationKind::Bridge))
                    if input.offer.is_some() || owner == caller.principal => {}
                Some(_) => return Err(BrokerError::refused(Outcome::PolicyDenied)),
                None => return Err(BrokerError::not_found()),
            }
            if authority
                .registration_removed(input.space, input.registration)
                .await?
                .is_some()
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let space = handle(shared, input.space);
            let accepted = ask_session(session, retry, space, |reply| Command::BridgeHandoff {
                caller,
                registration: input.registration,
                invitation: input.invitation,
                offer: input.offer,
                welcome: input.welcome,
                recipient: input.recipient,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &accepted)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::BRIDGE_HANDOFF_READ) => {
            let input: wire::BridgeHandoffRead = frame.open()?;
            let space = handle(shared, input.space);
            let handoffs = ask_session(session, retry, space, |reply| Command::BridgeHandoffs {
                visibility: held.visibility.clone(),
                caller,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &handoffs)?])
        }
        (caps::SIGNATURE_BINDING, crate::compact::COMPACT) => {
            let signed: rtk_proto::Signed<crate::compact::Submit> = wire::decode(&frame.body)?;
            let submit = signed.verify(&caller.key)?.clone();
            let open = ask_session(session, retry, handle(shared, submit.space), |reply| {
                Command::Compact {
                    caller,
                    submit: Box::new(submit),
                    reply,
                }
            })
            .await?;
            Ok(vec![Frame {
                body: wire::encode(&open)?,
                ..frame.clone()
            }])
        }
        (caps::SIGNATURE_BINDING, wire::ops::READMITTERS_READ) => {
            let request: wire::ReadmittersRead = frame.open()?;
            let named = ask_session(session, retry, handle(shared, request.space), |reply| {
                Command::Readmitters { caller, reply }
            })
            .await?;
            Ok(vec![Frame::wrap(0, &named)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::LEAVE) => {
            let request: wire::SpaceLeave = frame.open()?;
            let accepted = ask_session(session, retry, handle(shared, request.space), |reply| {
                Command::Leave {
                    refused: request.refused,
                    caller,
                    read: request.read,
                    reply,
                }
            })
            .await?;
            Ok(vec![Frame::wrap(0, &accepted)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::JOIN_CARD) => {
            let request: wire::JoinCardRead = frame.open()?;
            let accepted = ask_session(session, retry, handle(shared, request.space), |reply| {
                Command::JoinCard { reply }
            })
            .await?;
            Ok(vec![Frame::wrap(0, &accepted)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::PUSH_REGISTER) => {
            let register: wire::PushRegister = frame.open()?;
            // Withdrawal stays available after leaving. Only a current member
            // of a conversation served here can register.
            if !shared.appointed.is_empty() && !register.token.is_empty() {
                crate::succession::check_any(shared, &caller.certificate, caller.org).await?;
            }
            if register.token.len() > 4_096 {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            if register.token.is_empty() {
                shared.push_registrations.remove(caller.address());
                shared.push.withdraw(caller.address(), register.platform);
            } else {
                shared
                    .push
                    .register(caller.address(), register.platform, &register.token)
                    .map_err(BrokerError::refused)?;
                shared
                    .push_registrations
                    .insert(caller.address(), register.platform);
            }
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_PUT) => {
            let put: crate::blob::BlobPut = frame.open()?;
            member_of(shared, &caller, put.space).await?;
            shared
                .blobs
                .put(
                    &shared.journals,
                    caller.device,
                    &put,
                    shared.now(),
                    &shared.limits,
                )
                .await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_SEAL) => {
            let seal: crate::blob::BlobSeal = frame.open()?;
            member_of(shared, &caller, seal.space).await?;
            shared
                .blobs
                .seal(
                    &shared.journals,
                    shared.now(),
                    caller.device,
                    &seal,
                    shared.limits.max_blob_chunks,
                )
                .await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_GET) => {
            let get: crate::blob::BlobGet = frame.open()?;
            let (_guard, _) = file_access(shared, &caller, get.space).await?;
            let mut tx =
                crate::blob::file_tx(&shared.journals, shared.broker_id(), get.space).await?;
            let chunk = shared
                .blobs
                .get(&mut tx, &get, caller.device, shared.now(), held.visibility)
                .await?;
            Ok(vec![Frame::wrap(0, &chunk)?])
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_DELETE) => {
            let delete: crate::blob::BlobDelete = frame.open()?;
            let upload = shared.blobs.upload(delete.space, &delete.blob).await?;
            let (_guard, rights) = file_access(shared, &caller, delete.space).await?;
            shared
                .blobs
                .remove(
                    &shared.journals,
                    &delete,
                    upload,
                    Some((
                        caller.device,
                        crate::policy::holds(&rights, crate::policy::rights::BURN),
                    )),
                    shared.now(),
                )
                .await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: None,
                    data: None,
                },
            )?])
        }
        (caps::EVIDENCE_JOURNAL, core_ops::ATTEMPT_APPEND) => {
            let append: AttemptAppend = frame.open()?;
            let space = handle(shared, append.space);
            let ack = ask_session(session, retry, space, |reply| Command::Evidence {
                caller,
                approvals_through: append.approvals_through,
                event: append.event,
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        (caps::EVIDENCE_JOURNAL, wire::ops::APPROVAL_CONSUMPTION) => {
            let query: wire::ApprovalConsumptionQuery = frame.open()?;
            member_of(shared, &caller, query.space).await?;
            held.visibility.established().await;
            shared
                .journals
                .settle(rtk_proto::Scope::Space(query.space))
                .await?;
            let consumed = shared
                .journals
                .primary
                .state(
                    rtk_store::JournalKind::Evidence,
                    rtk_proto::Scope::Space(query.space),
                    wire::state_key("approval", &query.approval.0),
                )
                .await?
                .is_some();
            Ok(vec![Frame::wrap(
                0,
                &wire::ApprovalConsumptionStatus { consumed },
            )?])
        }
        _ if is_core(&cap, &op) => Err(BrokerError::refused(Outcome::Malformed)),
        _ => {
            let selected = rtk_types::capabilities::lookup(&cap)
                .is_some_and(|def| def.kind() == rtk_types::CapabilityKind::MandatorySecurity)
                || session.selection.contains(&frame.cap);
            // An invited guest presents a device-signed redemption via its
            // own negotiated session to exactly one partner (§13.5, §18.7).
            // A proxy has no optional capabilities by default. Only this
            // operation can use the serving broker's offered link level.
            #[cfg(feature = "gateway-links")]
            let selected = if crate::links::is_redemption(&frame) {
                let signed: Signed<rtk_links::tickets::TicketRelay> = decode(&frame.body)?;
                let key = caller.key;
                let route = run_compute(shared, move || Ok(signed.verify(&key)?.route)).await?;
                let (org, peer) = (route.issuer, route.broker);
                match session.origin {
                    None if selected => {
                        let pinned = shared
                            .federation
                            .as_ref()
                            .ok_or_else(BrokerError::not_found)?
                            .homes(org)
                            .any(|home| home == peer);
                        if !pinned {
                            return Err(BrokerError::not_found());
                        }
                        held.abroad = true;
                        return forward(
                            shared,
                            peer,
                            crate::introduction::NO_SPACE,
                            session,
                            frame,
                            caller.probationary,
                            None,
                        )
                        .await;
                    }
                    Some(_) if peer == shared.broker_id() => shared.offer.ids.contains(&frame.cap),
                    _ => return Err(BrokerError::not_found()),
                }
            } else {
                selected
            };
            // A client no longer offers a withdrawn level. The authenticated
            // owner can still ask to end serving, including after reconnect.
            #[cfg(feature = "gateway-links")]
            let selected = selected || rtk_links::endpoint::ends_serving(&cap, &op);
            let service = router.route(&frame.cap, &op);
            match service {
                Some(service) if selected => {
                    let mut selection = session.selection.clone();
                    if selection
                        .ids
                        .iter()
                        .any(|id| id.as_str() == rtk_types::capabilities::STORE_E1)
                        && !shared
                            .journals
                            .primary
                            .primary_durability()
                            .await?
                            .supports_e1()
                    {
                        selection
                            .ids
                            .retain(|id| id.as_str() != rtk_types::capabilities::STORE_E1);
                        if frame.cap.as_str() == rtk_types::capabilities::STORE_E1 {
                            return Err(BrokerError::refused(Outcome::CapabilityAbsent));
                        }
                    }
                    let interrupted_service = if only_asks(&cap, &op) {
                        BrokerError::refused(Outcome::TargetUnavailable)
                    } else {
                        unanswered()
                    };
                    let handled = service.handle(ServiceRequest {
                        caller,
                        selection,
                        frame,
                        authority: crate::context::authority(shared),
                    });
                    // A service never holds a request past shutdown.
                    tokio::select! {
                        frames = handled => Ok(frames),
                        () = shared.cancel.cancelled() => {
                            Err(interrupted_service)
                        }
                    }
                }
                _ => Err(BrokerError::refused(Outcome::CapabilityAbsent)),
            }
        }
    }
}

async fn dispatch_authority<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    session: &Arc<Session>,
    caller: Caller,
    visibility: &Visibility,
    frame: Frame,
) -> BrokerResult<Vec<Frame>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let retry = DurationMs::from_millis(shared.limits.retry_after_ms);
    let op = frame.op.clone();
    match op.as_str() {
        wire::ops::GRANT_FENCE => {
            let query: wire::GrantFence = frame.open()?;
            ask_session(session, retry, handle(shared, query.space), |reply| {
                Command::GrantFence {
                    caller,
                    applied: query.applied,
                    reply,
                }
            })
            .await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::Accepted {
                    seq: Some(query.applied),
                    data: None,
                },
            )?])
        }
        op if crate::partner_hook::kept_at_home(AUTHORITY_CAP, op) => {
            // A partner's member keeps them at its own broker (§18.7).
            if session.origin.is_some() {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let spaces = spaces_of(&frame).unwrap_or_default();
            let space = *spaces.first().ok_or_else(BrokerError::not_found)?;
            let place = crate::partner_hook::Place::here(space);
            crate::partner_hook::request(shared, &caller, place, &frame).await
        }
        wire::ops::WEBHOOK_DECLARE => {
            let input: wire::WebhookDeclare = frame.open()?;
            let rights = member_of(shared, &caller, input.space).await?;
            let right = if input.ingest {
                rtk_webhooks::registration::Kind::Ingest
            } else {
                rtk_webhooks::registration::Kind::Egress
            }
            .right();
            // A partner's member may too: its own endpoint serves the registration, so all this
            // broker holds is that it exists and whose it is (§18.7).
            let authority = crate::context::authority(shared);
            if !crate::policy::holds(&rights, right)
                || caller.probationary
                || authority
                    .registration_removed(input.space, input.registration)
                    .await?
                    .is_some()
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let ack = authority
                .declare_from(
                    input.space,
                    input.registration,
                    rtk_proto::RegistrationKind::Webhook,
                    caller.principal,
                    Some(caller.device),
                )
                .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::NOTIFY_DECLARE => {
            let input: wire::NotifyDeclare = frame.open()?;
            // This mutating RPC reaches only an applied, writable authority scope. Current
            // session identity and membership are checked here, rather than accepting a
            // cached endpoint assertion of freshness (PRD §5.1, §17.6).
            let rights = member_of(shared, &caller, input.space).await?;
            if !crate::policy::holds(&rights, crate::policy::rights::READ) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let authority = crate::context::authority(shared);
            if authority
                .registration_removed(input.space, input.registration)
                .await?
                .is_some()
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let ack = authority
                .declare_registration(
                    input.space,
                    input.registration,
                    rtk_proto::RegistrationKind::Notify,
                    caller.principal,
                )
                .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::AUTHORITY_HEADS => {
            let input: wire::AuthorityHeadsRead = frame.open()?;
            let rights = member_of(shared, &caller, input.space).await?;
            if !crate::policy::holds(&rights, crate::policy::rights::READ) {
                return Err(BrokerError::not_found());
            }
            visibility.established().await;
            let entries = crate::context::authority(shared)
                .committed(rtk_proto::Scope::Space(input.space), input.after, 128)
                .await?;
            crate::context::authority(shared)
                .retire_revoked(&entries)
                .await?;
            Ok(vec![Frame::wrap(0, &authority_diagnostics(entries))?])
        }
        wire::ops::PRINCIPAL_AUTHORITY_HEADS => {
            let input: wire::PrincipalAuthorityHeadsRead = frame.open()?;
            if input.principal != caller.principal {
                return Err(BrokerError::not_found());
            }
            let entries = crate::context::authority(shared)
                .committed(
                    rtk_proto::Scope::Principal(input.principal),
                    input.after,
                    128,
                )
                .await?;
            Ok(vec![Frame::wrap(0, &authority_diagnostics(entries))?])
        }
        #[cfg(feature = "gateway-links")]
        wire::ops::LINK_DIAGNOSTIC => {
            let input: wire::LinkDiagnosticRead = frame.open()?;
            let rights = member_of(shared, &caller, input.space).await?;
            if !crate::policy::holds(&rights, crate::policy::rights::READ) {
                return Err(BrokerError::not_found());
            }
            visibility.established().await;
            let value =
                crate::gateway::diagnostic(shared, input.space, input.link, input.after).await?;
            Ok(vec![Frame::wrap(0, &value)?])
        }
        wire::ops::NOTIFY_REMOVE | wire::ops::WEBHOOK_REMOVE => {
            use rtk_proto::RegistrationKind;
            let (space, registration, kind) = if op == wire::ops::WEBHOOK_REMOVE {
                let input: wire::WebhookRemove = frame.open()?;
                (input.space, input.registration, RegistrationKind::Webhook)
            } else {
                let input: wire::NotifyRemove = frame.open()?;
                (input.space, input.registration, RegistrationKind::Notify)
            };
            member_of(shared, &caller, space).await?;
            let authority = crate::context::authority(shared);
            match authority.registration_owner(space, registration).await? {
                Some(owner) if owner == (caller.principal, kind) => {}
                Some(_) => return Err(BrokerError::refused(Outcome::PolicyDenied)),
                None => return Err(BrokerError::not_found()),
            }
            let ack = authority
                .remove_registration(space, registration, kind)
                .await?;
            if kind == RegistrationKind::Webhook {
                let place = crate::partner_hook::Place::here(space);
                crate::ingest_hook::forget(shared, place, registration).await?;
            }
            let committed = authority
                .committed(
                    rtk_proto::Scope::Space(space),
                    ack.position.saturating_sub(1),
                    1,
                )
                .await?;
            let head = committed
                .into_iter()
                .next()
                .filter(|entry| entry.head.position == ack.position)
                .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?
                .head;
            Ok(vec![if kind == RegistrationKind::Webhook {
                Frame::wrap(0, &wire::WebhookRemoved { head })?
            } else {
                Frame::wrap(0, &wire::NotifyRemoved { head })?
            }])
        }
        wire::ops::NOTIFY_GET | wire::ops::WEBHOOK_GET => {
            use rtk_proto::RegistrationKind;
            let (input, kind, after) = if op == wire::ops::WEBHOOK_GET {
                let wire::WebhookGet {
                    space,
                    registration,
                    after,
                } = frame.open()?;
                (
                    wire::NotifyGet {
                        space,
                        registration,
                    },
                    RegistrationKind::Webhook,
                    Some(after),
                )
            } else {
                (frame.open()?, RegistrationKind::Notify, None)
            };
            member_of(shared, &caller, input.space).await?;
            let authority = crate::context::authority(shared);
            if authority
                .registration_owner(input.space, input.registration)
                .await?
                != Some((caller.principal, kind))
            {
                return Err(BrokerError::not_found());
            }
            visibility.established().await;
            Ok(vec![Frame::wrap(
                0,
                &wire::NotifyStatus {
                    removed: authority
                        .registration_removed(input.space, input.registration)
                        .await?
                        .is_some(),
                    through: match after {
                        Some(after) => crate::ping_hook::tail(shared, input.space, after).await?,
                        None => rtk_types::Seq(0),
                    },
                },
            )?])
        }
        wire::ops::BRIDGE_DECLARE => {
            let input: wire::BridgeDeclare = frame.open()?;
            // Attaching a bridge needs the named right (PRD §17.6) and nothing more: a delegate
            // who holds `bridge:attach` need not administer the space, and an administrator
            // without it cannot attach. Admission of the bridge has its own checks.
            let rights = member_of(shared, &caller, input.space).await?;
            // A probationary identity attaches none, whatever its role says (§13.3).
            if caller.probationary
                || !crate::policy::holds(&rights, crate::policy::rights::BRIDGE_ATTACH)
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let authority = crate::context::authority(shared);
            if authority
                .registration_removed(input.space, input.registration)
                .await?
                .is_some()
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let ack = authority
                .declare_registration(
                    input.space,
                    input.registration,
                    rtk_proto::RegistrationKind::Bridge,
                    caller.principal,
                )
                .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::BRIDGE_REMOVE => {
            let input: wire::BridgeRemove = frame.open()?;
            let rights = member_of(shared, &caller, input.space).await?;
            let authority = crate::context::authority(shared);
            match authority
                .registration_owner(input.space, input.registration)
                .await?
            {
                Some((owner, rtk_proto::RegistrationKind::Bridge))
                    if owner == caller.principal
                        || crate::policy::holds(&rights, crate::policy::rights::ADMIN) => {}
                Some(_) => return Err(BrokerError::refused(Outcome::PolicyDenied)),
                None => return Err(BrokerError::not_found()),
            }
            let ack = authority
                .remove_registration(
                    input.space,
                    input.registration,
                    rtk_proto::RegistrationKind::Bridge,
                )
                .await?;
            let head = authority
                .committed(
                    rtk_proto::Scope::Space(input.space),
                    ack.position.saturating_sub(1),
                    1,
                )
                .await?
                .into_iter()
                .next()
                .filter(|entry| entry.head.position == ack.position)
                .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?
                .head;
            Ok(vec![Frame::wrap(0, &wire::BridgeRemoved { head })?])
        }
        wire::ops::BRIDGE_GET => {
            let input: wire::BridgeGet = frame.open()?;
            // Every member may read an attachment's state: the bridge endpoint itself must
            // learn of its removal without holding any administrative right.
            member_of(shared, &caller, input.space).await?;
            visibility.established().await;
            rtk_env::failpoints::rendezvous("broker.bridge_get").await;
            let authority = crate::context::authority(shared);
            let Some((registrant, rtk_proto::RegistrationKind::Bridge)) = authority
                .registration_owner(input.space, input.registration)
                .await?
            else {
                return Err(BrokerError::not_found());
            };
            // An attachment does not outlive its registrant's standing, and a revocation is here
            // before the Remove that tells the space.
            let device = rtk_proto::RevocationTarget::Device {
                principal: registrant,
                device: input.device,
            };
            let removed = authority
                .registration_removed(input.space, input.registration)
                .await?
                .is_some()
                || authority
                    .revoked(rtk_proto::RevocationTarget::Principal(registrant))
                    .await?
                || authority.revoked(device).await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::BridgeStatus {
                    registrant,
                    removed,
                },
            )?])
        }
        wire::ops::CHECK_PROJECTION => {
            let query: wire::CheckProjection = frame.open()?;
            let status = match crate::projection::answer(shared, &query).await? {
                Some(status) => status,
                None => match crate::projection::relay(shared, &caller, &query).await? {
                    Some(status) => status,
                    None => crate::projection::unknown(shared, &query)?,
                },
            };
            Ok(vec![Frame::wrap(0, &status)?])
        }
        wire::ops::PROJECTION_BURN => {
            let burn: wire::ProjectionBurn = frame.open()?;
            let ack = ask_session(session, retry, handle(shared, burn.target.space), |reply| {
                Command::Burn {
                    caller,
                    target: burn.target,
                    authorization: rtk_proto::BurnAuthorization::Projection(Box::new(burn.end)),
                    reply,
                }
            })
            .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::BURN => {
            let burn: wire::BurnSubmit = frame.open()?;
            let space = handle(shared, burn.request.statement.target.space);
            let ack = ask_session(session, retry, space, |reply| Command::Burn {
                caller,
                target: burn.request.statement.target,
                authorization: rtk_proto::BurnAuthorization::Explicit(burn.request),
                reply,
            })
            .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::REVOKE => {
            let revoke: wire::RevokeSubmit = frame.open()?;
            if let rtk_proto::RevocationTarget::Secret { space, .. }
            | rtk_proto::RevocationTarget::SecretThrough { space, .. } = &revoke.target
            {
                if shared
                    .now()
                    .as_millis()
                    .abs_diff(revoke.requested_at.as_millis())
                    > shared.limits.replay_window_ms
                {
                    return Err(BrokerError::refused(Outcome::PolicyInputStale));
                }
                if !shared.limiter.allow_identity(
                    "secret-revocation",
                    &caller,
                    shared.rates.secret_revocations,
                    &shared.rates,
                    shared.now(),
                ) {
                    return Err(BrokerError::refused(Outcome::Overloaded));
                }
                let target = handle(shared, *space);
                let event = rtk_proto::AuthorityEvent::Revocation {
                    id: revoke.id,
                    target: revoke.target,
                    compromised_since: revoke.compromised_since,
                    at: revoke.requested_at,
                };
                let ack = ask_session(session, retry, target, |reply| Command::SecretRevocation {
                    credential: Box::new(caller.credential),
                    event,
                    reply,
                })
                .await?;
                return Ok(vec![Frame::wrap(0, &ack)?]);
            }
            let removal = wire::DecidedRemoval {
                revocation: revoke,
                ground: None,
                removal: None,
            };
            let ack = crate::authority::revoke(shared, sessions, &caller, removal).await?;
            crate::identity::followed(shared, None, caller.principal).await;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::REMOVE_DECIDED => {
            let ack = crate::authority::revoke(shared, sessions, &caller, frame.open()?).await?;
            crate::identity::followed(shared, None, caller.principal).await;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::REVOKE_MEMBER => {
            let ack = crate::authority::revoke_member(shared, sessions, frame.open()?).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::PRINCIPAL_STATUS => {
            let submit: wire::PrincipalStatusSubmit = frame.open()?;
            let ack = crate::authority::principal_status(shared, sessions, submit).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::ORG_ROOT_SUBMIT => {
            let ack = crate::org_root::submit(shared, frame.open()?).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::ORG_ROOT_READ => {
            let read: wire::OrgRootRead = frame.open()?;
            Ok(vec![Frame::wrap(
                0,
                &crate::org_root::read(shared, read.org).await?,
            )?])
        }
        wire::ops::CARD_PUBLISH => {
            let publish: wire::CardPublish = frame.open()?;
            let ack = crate::authority::publish_card(shared, &caller, publish.card, true).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::CARD_EDIT => {
            let edit: wire::CardEdit = frame.open()?;
            let ack = crate::authority::publish_card(shared, &caller, edit.card, false).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::CARD_READ => {
            let _: wire::CardRead = frame.open()?;
            let state = crate::authority::card_state(shared, &caller).await?;
            Ok(vec![Frame::wrap(0, &state)?])
        }
        wire::ops::CARD_UNLIST => {
            let unlist: wire::CardUnlist = frame.open()?;
            let ack = crate::authority::unlist(shared, &caller, unlist).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::CONSENT_FILTER => {
            let filter: wire::ConsentFilterSubmit = frame.open()?;
            let ack = crate::authority::consent_filter(shared, &caller, filter).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::QUIET_HOURS => {
            let submit: wire::QuietHoursSubmit = frame.open()?;
            let ack = crate::authority::quiet_hours(shared, &caller, submit).await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::QUIET_HOURS_READ => {
            let wire::QuietHoursRead {} = frame.open()?;
            let choice = shared
                .journals
                .quiet_hours(caller.principal)
                .await?
                .map(|(at, hours)| wire::QuietHoursChoice { at, hours });
            Ok(vec![Frame::wrap(0, &wire::QuietHoursCurrent { choice })?])
        }
        wire::ops::IDENTITY_SUBMIT => {
            let submit: wire::IdentitySubmit = frame.open()?;
            let receipt = crate::identity::submit(shared, &caller, submit).await?;
            crate::identity::followed(shared, None, receipt.receipt.statement.principal).await;
            Ok(vec![Frame::wrap(0, &receipt)?])
        }
        wire::ops::IDENTITY_MEMBERSHIP => {
            let upgrade: wire::IdentityMembership = frame.open()?;
            let space = upgrade.permission.statement.space;
            let from = (caller.principal, caller.device);
            let entry = match Vouched::abroad(shared, caller.org) {
                true => crate::space::listed(shared, from, space)
                    .await
                    .ok()
                    .flatten(),
                false => None,
            };
            let vouched = match entry {
                Some(entry) => {
                    let asked = (caller.org, entry.certificate, upgrade.permission.clone());
                    let _place = session.peer_slots.reserve(&shared.limits)?;
                    Vouched::by_homes(shared, session, vec![asked]).await
                }
                None => Vouched::default(),
            };
            let ack = ask_session(session, retry, handle(shared, space), |reply| {
                Command::IdentityMembership {
                    caller,
                    permission: upgrade.permission,
                    vouched,
                    reply,
                }
            })
            .await?;
            Ok(vec![Frame::wrap(0, &ack)?])
        }
        wire::ops::IDENTITY_LOG => {
            let read: wire::IdentityLogRead = frame.open()?;
            let log = crate::identity::log(shared, &caller, read, visibility, &session.peer_slots)
                .await?;
            Ok(vec![Frame::wrap(0, &log)?])
        }
        wire::ops::PEER_DIRECTORY => {
            let _: wire::PeerDirectoryRead = frame.open()?;
            let directory = shared
                .federation
                .as_ref()
                .map(|federation| federation.directory())
                .unwrap_or_default();
            let key = shared.keys.signing().clone();
            let directory =
                run_compute(shared, move || Ok(Signed::sign(directory.clone(), &key)?)).await?;
            Ok(vec![Frame::wrap(
                0,
                &wire::PeerDirectoryResult { directory },
            )?])
        }
        wire::ops::KT_READ => {
            let read: wire::KtRead = frame.open()?;
            let kt = shared.kt.clone();
            let (entry, size) = run_compute(shared, move || {
                kt.require_complete()?;
                Ok((kt.entry(read.principal)?, kt.head().size))
            })
            .await?;
            Ok(vec![Frame::wrap(0, &wire::KtCurrent { entry, size })?])
        }
        wire::ops::ENROLLMENT_EXCHANGE => {
            let exchange: wire::EnrollmentExchange = frame.open()?;
            crate::identity::authority_access(shared, &exchange.access, caller.principal).await?;
            #[cfg(feature = "postgres")]
            if let Some(pool) = shared.leases.postgres_pool() {
                let requests = crate::enrollment_relay::postgres::exchange(
                    pool,
                    &shared.keys,
                    exchange.access.authority.org,
                    exchange.answers,
                )
                .await?;
                return Ok(vec![Frame::wrap(0, &wire::EnrollmentPage { requests })?]);
            }
            let requests = if let Some(federation) = &shared.federation {
                federation
                    .enrollment(&shared.enrollment_relay, exchange)
                    .await?
            } else {
                shared.enrollment_relay.exchange(
                    shared.broker_id(),
                    exchange.access.authority.org,
                    exchange.answers,
                    crate::enrollment_relay::PAGE,
                )?
            };
            Ok(vec![Frame::wrap(0, &wire::EnrollmentPage { requests })?])
        }
        wire::ops::KT_PUBLISH => {
            let publish: wire::KtPublish = frame.open()?;
            let published = crate::identity::publish_kt(shared, publish).await?;
            Ok(vec![Frame::wrap(0, &published)?])
        }
        _ => Err(BrokerError::refused(Outcome::Malformed)),
    }
}

/// Reads may use any matching home. A change is sent once, after exactly
/// one destination has answered for the recipient or the existing exchange.
async fn across_homes<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Session,
    frame: Frame,
    across: wire::IntroductionAcross,
    probationary: bool,
) -> BrokerResult<Vec<Frame>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use wire::AcrossRequest;
    let federation = shared
        .federation
        .as_ref()
        .ok_or_else(BrokerError::not_found)?;
    let peers: Vec<_> = federation.homes(across.org).collect();
    let nowhere = crate::introduction::NO_SPACE;
    match peers.as_slice() {
        [] => return Err(BrokerError::not_found()),
        [peer] => return forward(shared, *peer, nowhere, session, frame, probationary, None).await,
        _ => {}
    }
    let submit = matches!(&across.request, AcrossRequest::Submit(_));
    let request = match across.request {
        AcrossRequest::Submit(change) => match change.step {
            wire::IntroductionStep::Introduce(_) => {
                AcrossRequest::Cards(wire::IntroductionCardRead {
                    principal: change.recipient,
                })
            }
            _ => AcrossRequest::Read(wire::IntroductionRead {
                recipient: change.recipient,
                id: change.id,
            }),
        },
        query => query,
    };
    let cards = matches!(&request, AcrossRequest::Cards(_));
    let probe = Frame::wrap(
        frame.corr,
        &wire::IntroductionAcross {
            org: across.org,
            request,
        },
    )?;
    let mut answers: futures::stream::FuturesUnordered<_> = peers
        .into_iter()
        .map(|peer| {
            let request = forward(
                shared,
                peer,
                nowhere,
                session,
                probe.clone(),
                probationary,
                None,
            );
            async move { (peer, request.await) }
        })
        .collect();
    let mut destination = None;
    let mut uncertain = false;
    let unavailable = || BrokerError::refused(Outcome::TargetUnavailable);
    while let Some((peer, answer)) = answers.next().await {
        let Ok(frames) = answer else {
            uncertain = true;
            continue;
        };
        let [reply] = frames.as_slice() else {
            uncertain = true;
            continue;
        };
        if reply
            .open::<Refused>()
            .is_ok_and(|r| r.outcome == Outcome::NotFound)
        {
            continue;
        }
        let found = if cards {
            reply
                .open::<wire::IntroductionCards>()
                .is_ok_and(|c| !c.cards.is_empty())
        } else {
            reply.open::<wire::IntroductionContent>().is_ok()
        };
        if !found {
            uncertain = true;
        } else if !submit {
            return Ok(frames);
        } else if destination.replace(peer).is_some() {
            return Err(unavailable());
        }
    }
    if uncertain {
        return Err(unavailable());
    }
    let peer = destination.ok_or_else(BrokerError::not_found)?;
    forward(shared, peer, nowhere, session, frame, probationary, None).await
}

/// Forward `frame` of `session`'s device for `space` to `peer`, the next broker toward the
/// space's sequencer. That one's not-found may hide a private space of its own, so it stands under
/// the same condition as one of this broker ([`all_peers_answer`]).
async fn forward<P, J>(
    shared: &Arc<Shared<P, J>>,
    peer: rtk_proto::BrokerId,
    space: SpaceId,
    session: &Session,
    frame: Frame,
    probationary: bool,
    visibility: Option<&Visibility>,
) -> BrokerResult<Vec<Frame>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let federation = shared
        .federation
        .as_ref()
        .ok_or_else(|| BrokerError::refused(Outcome::TargetUnavailable))?;
    if frame.is::<SendMessage>() {
        let message = frame.open::<SendMessage>()?;
        presenting_session(shared, session, &message.header.statement).await?;
    } else if frame.is::<wire::ChildSend>() {
        let child = frame.open::<wire::ChildSend>()?;
        presenting_session(shared, session, &child.message.header.statement).await?;
    } else if frame.is::<wire::RelayedSend>() {
        let relayed = frame.open::<wire::RelayedSend>()?;
        presenting_session(shared, session, &relayed.message.statement.header.statement).await?;
    } else if frame.is::<wire::RelayedCommit>() {
        let relayed = frame.open::<wire::RelayedCommit>()?;
        presenting_session(shared, session, &relayed.commit.statement.header.statement).await?;
    }
    let _place = session.peer_slots.take(peer, &shared.limits)?;
    let authorities = crate::org_root::trust(shared, session.caller.org)
        .await?
        .authorities()
        .to_vec();
    let resume = frame.is::<SessionResume>();
    let about_space = resume || frame.is::<Receipts>() || spaces_of(&frame).is_some();
    let read_only = resume || only_asks(frame.cap.as_str(), &frame.op);
    let visibility = visibility.cloned().unwrap_or_else(|| Visibility {
        confirmed: Some(Arc::default()),
        ..Visibility::default()
    });
    let query = federation.forward(
        peer,
        space,
        session,
        frame,
        probationary,
        authorities.clone(),
        visibility.clone(),
    );
    let frames = if resume {
        // The peer owns any subscription it already accepted, for this session
        // only. A retry on the same session is idempotent.
        tokio::time::timeout(LOOKUP_ROUND, query)
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??
    } else {
        query.await?
    };
    let missing = |answer: &Frame| {
        answer
            .open::<Refused>()
            .is_ok_and(|refused| refused.outcome == Outcome::NotFound)
    };
    // A restored relay cannot see the roster. Before disclosing its restore
    // refusal, use the permitted zero-item cursor read on the same session.
    // Never retry the original operation or return any of the preview data.
    if about_space
        && frames.iter().any(|answer| {
            answer.open::<Refused>().is_ok_and(|r| {
                matches!(
                    r.outcome,
                    Outcome::JournalUnavailable
                        | Outcome::OutcomeUnknown {
                            reason: Some(rtk_types::UnknownReason::EvidenceGap)
                        }
                )
            })
        })
    {
        let check = Frame::wrap(
            u64::from_be_bytes(random()),
            &CursorRead {
                space,
                after: Seq(0),
                max: 0,
            },
        )?;
        // Both checks share the last round. A lost reply cannot be taken
        // as evidence that a write failed.
        let (visible, available) = tokio::join!(
            tokio::time::timeout(
                LOOKUP_ROUND,
                federation.forward(
                    peer,
                    space,
                    session,
                    check,
                    probationary,
                    authorities,
                    Visibility::default()
                )
            ),
            all_peers_answer(shared)
        );
        let answers = visible.ok().and_then(Result::ok).unwrap_or_default();
        let allowed = answers.iter().any(|answer| {
            answer
                .open::<CursorEnd>()
                .is_ok_and(|end| end.space == space)
        });
        if !allowed && (read_only || answers.iter().any(missing)) {
            available?;
            return Err(if answers.iter().any(missing) {
                BrokerError::not_found()
            } else {
                BrokerError::refused(Outcome::TargetUnavailable)
            });
        }
    }
    if frames.iter().any(missing) && !visibility.known() {
        all_peers_answer(shared).await?;
    }
    Ok(frames)
}

// Start the clock only as a space enters the active window. Take answers
// in completion order so one missing reply cannot pin every later slot.
async fn space_answers<F: Future<Output = BrokerResult<()>>>(
    requests: Vec<F>,
    expired: fn() -> BrokerError,
) -> Vec<BrokerResult<()>> {
    // Keep only the verdicts in request order for the existing refusal
    // precedence rules. No request outlives this batch.
    let mut answers = vec![Ok(()); requests.len()];
    let mut pending = futures::stream::iter(requests.into_iter().enumerate())
        .map(|(index, request)| async move {
            (index, tokio::time::timeout(answer_wait(), request).await)
        })
        .buffer_unordered(RESUMES);
    while let Some((index, result)) = pending.next().await {
        answers[index] = result.unwrap_or_else(|_| Err(expired()));
    }
    answers
}

/// Honor the longest partner delay (§15.2) ahead of either operation's other refusals.
fn group_failure(
    failure: &mut Option<BrokerError>,
    error: BrokerError,
    replace: impl FnOnce(&BrokerError) -> bool,
) {
    if let (
        Some(BrokerError::Overloaded { retry_after }),
        BrokerError::Overloaded { retry_after: other },
    ) = (&mut *failure, &error)
    {
        *retry_after = (*retry_after).max(*other);
    } else if matches!(error, BrokerError::Overloaded { .. })
        || failure.as_ref().is_none_or(replace)
    {
        *failure = Some(error);
    }
}

fn retry_delay(error: BrokerError, fallback_ms: u64) -> u64 {
    match error {
        BrokerError::Overloaded { retry_after } => retry_after.as_millis(),
        _ => fallback_ms,
    }
}

/// Whether what `error` refused may be taken later.
fn passes(error: &BrokerError) -> bool {
    matches!(
        error.outcome(),
        Outcome::Overloaded | Outcome::TargetUnavailable | Outcome::JournalUnavailable
    )
}

/// A receipt group or subscription needs one unambiguous answer from its sequencer.
fn confirmation(answers: &[Frame], corr: u64) -> BrokerResult<()> {
    let [answer] = answers else {
        return Err(BrokerError::refused(Outcome::TargetUnavailable));
    };
    if answer.corr == corr {
        if answer.open::<wire::Accepted>().is_ok() {
            return Ok(());
        }
        if let Ok(Overloaded { retry_after }) = answer.open() {
            return Err(BrokerError::Overloaded { retry_after });
        }
        if let Ok(Refused { outcome }) = answer.open() {
            return Err(BrokerError::refused(outcome));
        }
    }
    Err(BrokerError::refused(Outcome::TargetUnavailable))
}

/// Take the receipts for `space`, here or through the peer toward its sequencer.
async fn take_receipts<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Arc<Session>,
    caller: &Caller,
    corr: u64,
    space: SpaceId,
    receipts: Vec<Signed<rtk_proto::Receipt>>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let reach = remote_space(shared, session, space).await?;
    if let Reach::Peer(peer) = reach {
        let frame = Frame::wrap(corr, &Receipts { receipts })?;
        let answers = forward(
            shared,
            peer,
            space,
            session,
            frame,
            caller.probationary,
            None,
        )
        .await?;
        return confirmation(&answers, corr);
    }
    let retry = DurationMs::from_millis(shared.limits.retry_after_ms);
    let result = ask_session(session, retry, handle(shared, space), |reply| {
        Command::Receipts {
            caller: caller.clone(),
            receipts,
            reply,
        }
    })
    .await;
    match reach {
        Reach::Here => unless_elsewhere(shared, session, caller, space, result).await,
        _ => result,
    }
}

/// Resume one cursor here or at its sequencer. Only a confirmed subscription succeeds.
async fn resume_space<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Session,
    caller: &Caller,
    corr: u64,
    cursor: Cursor,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let space = cursor.space;
    let reach = tokio::time::timeout(
        LOOKUP_ROUND + NOT_FOUND_FLOOR,
        remote_space(shared, session, space),
    )
    .await
    .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??;
    if let Reach::Peer(peer) = reach {
        // A remote resume opens a live stream. During recovery use explicit cursor
        // reads; only local resumes can limit catch-up to stored data.
        shared.journals.require_not_fail_closed()?;
        let cursors = vec![cursor];
        let frame = Frame::wrap(corr, &SessionResume { cursors })?;
        let answers = forward(
            shared,
            peer,
            space,
            session,
            frame,
            caller.probationary,
            None,
        )
        .await?;
        return confirmation(&answers, corr);
    }
    // Decide a miss before submitting the subscription, which may outlive
    // its waiter. Subscribe itself checks again under actor serialization.
    let follows = session.outbox.lock().await.follows(space);
    let mut result = if follows {
        Ok(())
    } else {
        check_cursor(cursor.after)?;
        match reader(
            shared,
            caller,
            space,
            cursor.after,
            tokio::time::Instant::now() + LOOKUP_ROUND,
        )
        .await
        {
            Ok(_) => session.subscribe(shared, cursor).await,
            Err(error) => Err(error),
        }
    };
    if matches!(reach, Reach::Here) {
        result = unless_elsewhere(shared, session, caller, space, result).await;
    }
    result
}

/// Follow a partner's space from `cursor` in a session without a connection (§17.3).
pub(crate) async fn resume_abroad<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Session,
    cursor: Cursor,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let corr = u64::from_be_bytes(random());
    resume_space(shared, session, &session.caller, corr, cursor).await
}

/// Where a request about a space is answered (§18.1).
enum Reach {
    /// Toward the space's sequencer through this peer.
    Peer(rtk_proto::BrokerId),
    /// Here: this broker sequences the space, or cannot tell now.
    Here,
    /// Here as well, because no other broker has the space or is to be asked.
    Nowhere,
}

/// How this broker reaches `space`'s sequencer (never through a peer for a proxied session: a
/// forwarding broker relays below sessions). `target-unavailable` when a peer that may be the way
/// cannot be asked now.
async fn remote_space<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Session,
    space: SpaceId,
) -> BrokerResult<Reach>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(federation) = &shared.federation else {
        return Ok(Reach::Here);
    };
    if session.origin.is_some() {
        return Ok(Reach::Nowhere);
    }
    if crate::space::exists(shared, space).await.unwrap_or(true) {
        return Ok(Reach::Here);
    }
    let _place = session.peer_slots.reserve(&shared.limits)?;
    Ok(match federation.locate(space, LOOKUP_ROUND).await? {
        Some(peer) => Reach::Peer(peer),
        None => Reach::Nowhere,
    })
}

/// `result` of a request for `space` at this broker. A not-found for somebody who is not in the
/// space stands only if every peer can be asked ([`all_peers_answer`]).
async fn unless_elsewhere<P, J, T>(
    shared: &Arc<Shared<P, J>>,
    session: &Session,
    caller: &Caller,
    space: SpaceId,
    result: BrokerResult<T>,
) -> BrokerResult<T>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Err(BrokerError::Refused(Outcome::NotFound)) = &result
        && shared.federation.as_ref().is_some_and(|f| f.has_partners())
        && !matches!(
            tokio::time::timeout(NOT_FOUND_FLOOR, member_of(shared, caller, space)).await,
            Ok(Ok(_))
        )
    {
        let _place = session.peer_slots.reserve(&shared.limits)?;
        all_peers_answer(shared).await?;
    }
    result
}

/// Ask every peer for a space that does not exist, before somebody hears not-found of one that does.
/// Of a missing space they hear `target-unavailable` while a peer that may have it cannot be asked,
/// so the same goes for a private one, and both answers take as long (§13.9).
async fn all_peers_answer<P, J>(shared: &Arc<Shared<P, J>>) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Some(federation) = &shared.federation {
        federation
            .locate(SpaceId::from_bytes(random()), LOOKUP_ROUND)
            .await?;
    }
    Ok(())
}

/// The one peer that reaches the sequencer of all of `spaces`, with the first of them. A question
/// about spaces of several sequencers goes nowhere and is refused here, as is one about none.
async fn remote_spaces<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Session,
    spaces: &[SpaceId],
) -> BrokerResult<Option<(Reach, SpaceId)>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(first) = spaces.first().copied() else {
        return Ok(None);
    };
    let reach = remote_space(shared, session, first).await?;
    if let Reach::Peer(peer) = reach {
        // As many as an endpoint may have. Each is looked for once and remembered.
        if spaces.len() > 1024 {
            return Ok(None);
        }
        for space in &spaces[1..] {
            match remote_space(shared, session, *space).await? {
                Reach::Peer(other) if other == peer => {}
                Reach::Peer(_) => return Ok(None),
                here => return Ok(Some((here, *space))),
            }
        }
    }
    Ok(Some((reach, first)))
}

/// Where a request about spaces is answered, with the first of them; `None` for any other request.
/// `abroad` is set for one, because a peer may have to be asked.
async fn remote_target<P, J>(
    shared: &Arc<Shared<P, J>>,
    session: &Session,
    frame: &Frame,
    abroad: &mut bool,
) -> BrokerResult<Option<(Reach, SpaceId)>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if shared.federation.is_none() || session.origin.is_some() {
        return Ok(None);
    }
    match spaces_of(frame) {
        Some(spaces) => {
            *abroad = true;
            remote_spaces(shared, session, &spaces).await
        }
        None => Ok(None),
    }
}

/// The only source operations carried by a fresh destination session.
pub fn archive_request(frame: &Frame, source: SpaceId) -> bool {
    matches!(
        (frame.cap.as_str(), frame.op.as_str()),
        (
            caps::SIGNATURE_BINDING,
            "burn.sync"
                | crate::read_claim::READ_CLAIM
                | crate::read_claim::CLAIM_WITH_EVIDENCE
                | crate::cut::VOUCHED
        ) | (AUTHORITY_CAP, wire::ops::BURN)
            | (
                rtk_types::capabilities::FILE_USE,
                "sequencer.key" | "file.read"
            )
    ) && spaces_of(frame).is_some_and(|ids| ids == [source])
}

/// The spaces a request is about.
pub fn spaces_of(frame: &Frame) -> Option<Vec<SpaceId>> {
    let space = match (frame.cap.as_str(), frame.op.as_str()) {
        (rtk_types::capabilities::FILE_USE, "file.read") => {
            frame
                .open::<crate::sequencer_key::FileRead>()
                .ok()?
                .get
                .space
        }
        (rtk_types::capabilities::FILE_USE, "sequencer.key") => {
            frame.open::<crate::sequencer_key::KeyRequest>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, crate::succession::fresh::SETTLE) => {
            wire::decode::<Signed<crate::succession::fresh::Settlement>>(&frame.body)
                .ok()?
                .statement
                .destination
        }
        (
            caps::SIGNATURE_BINDING,
            crate::succession::INSTALLED | crate::succession::FILES | crate::succession::KEYS,
        ) => wire::decode::<SpaceId>(&frame.body).ok()?,
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::endpoint::CREATE) => {
            wire::decode::<Signed<rtk_links::wire::CreateRequest>>(&frame.body)
                .ok()?
                .statement
                .record
                .declaration()
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::deposits::POLL) => {
            wire::decode::<Signed<rtk_links::deposits::DepositPoll>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::deposits::FETCH) => {
            wire::decode::<Signed<rtk_links::deposits::DepositFetch>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::deposits::ACCEPT) => {
            wire::decode::<Signed<rtk_links::deposits::DepositAccept>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::deposits::REJECT) => {
            wire::decode::<Signed<rtk_links::deposits::DepositReject>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::deposits::LANDED) => {
            wire::decode::<Signed<rtk_links::deposits::DepositLanded>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::endpoint::INVALIDATE) => {
            wire::decode::<Signed<rtk_links::wire::InvalidateLink>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::endpoint::INVENTORY) => {
            wire::decode::<Signed<rtk_links::endpoint::InventoryQuery>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        ("link.l0" | "link.l1" | "link.l2" | "link.l3", rtk_links::endpoint::LIST) => {
            wire::decode::<Signed<rtk_links::endpoint::LinkListQuery>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        #[cfg(feature = "gateway-links")]
        (
            "link.l0" | "link.l1" | "link.l2" | "link.l3",
            rtk_links::endpoint::GET | rtk_links::endpoint::REVOKE,
        ) => {
            wire::decode::<Signed<rtk_links::endpoint::LinkQuery>>(&frame.body)
                .ok()?
                .statement
                .space
        }
        (caps::SIGNATURE_BINDING, "request.force-close") => {
            frame
                .open::<crate::request_control::ForceClose>()
                .ok()?
                .space
        }
        (caps::SIGNATURE_BINDING, "floor.change") => {
            frame.open::<crate::floor::FloorChange>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, "quorum.watch") => {
            frame.open::<crate::quorum::QuorumWatch>().ok()?.space
        }
        (
            caps::SIGNATURE_BINDING,
            crate::read_claim::READ_CLAIM | crate::read_claim::CLAIM_WITH_EVIDENCE,
        ) => crate::read_claim::target(frame)?.space,
        // What an endpoint asks about its spaces it asks each sequencer about its own (§18.1).
        (caps::SIGNATURE_BINDING, crate::endpoint_state::OBSERVE_SPACE) => {
            let state: Signed<crate::endpoint_state::DeviceState> =
                wire::decode(&frame.body).ok()?;
            let [(space, _)] = state.statement.epochs.as_slice() else {
                return None;
            };
            *space
        }
        (caps::SIGNATURE_BINDING, crate::endpoint_state::REJOIN_POINT) => {
            let query: Signed<crate::endpoint_state::RejoinQuery> =
                wire::decode(&frame.body).ok()?;
            query.statement.space
        }
        (caps::SIGNATURE_BINDING, "endpoint.checkpoint") => {
            let query: Signed<rtk_proto::GenerationExchange> = wire::decode(&frame.body).ok()?;
            query.statement.current.statement.space
        }
        (caps::SIGNATURE_BINDING, "endpoint.startup") => {
            let query: Signed<crate::endpoint_state::StartupQuery> =
                wire::decode(&frame.body).ok()?;
            let epochs = &query.statement.local.statement.epochs;
            let spaces: Vec<_> = epochs.iter().map(|(space, _)| *space).collect();
            return Some(spaces);
        }
        (caps::SIGNATURE_BINDING, "endpoint.feeds" | crate::endpoint_feeds::SPACE_FEEDS) => {
            let query: Signed<crate::endpoint_feeds::FeedQuery> = wire::decode(&frame.body).ok()?;
            return Some(query.statement.spaces);
        }
        (caps::SIGNATURE_BINDING, "endpoint.evidence") => {
            let query: Signed<crate::endpoint_evidence::SyncRequest> =
                wire::decode(&frame.body).ok()?;
            query.statement.space
        }
        (caps::SIGNATURE_BINDING, crate::endpoint_evidence::EVIDENCE_GAP) => {
            let query: Signed<crate::endpoint_evidence::GapRequest> =
                wire::decode(&frame.body).ok()?;
            query.statement.space
        }
        (caps::SIGNATURE_BINDING, crate::report_tag::CHECK) => {
            let query: Signed<crate::report_tag::Query> = wire::decode(&frame.body).ok()?;
            query.statement.annotation.statement.space
        }
        (caps::SIGNATURE_BINDING, crate::cut::VOUCHED) => {
            let query: Signed<crate::cut::CutQuery> = wire::decode(&frame.body).ok()?;
            query.statement.space
        }
        (caps::SIGNATURE_BINDING, "burn.sync" | crate::burn_feed::CLOSED) => {
            let query: Signed<crate::burn_feed::Query> = wire::decode(&frame.body).ok()?;
            query.statement.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::APPROVED_BUDGET_SETTLE) => {
            frame
                .open::<wire::ApprovedBudgetSettle>()
                .ok()?
                .operation
                .space
        }
        (caps::SIGNATURE_BINDING, core_ops::SEND) => {
            frame.open::<SendMessage>().ok()?.header.statement.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::COMMIT) => {
            frame
                .open::<wire::MembershipCommit>()
                .ok()?
                .header
                .statement
                .space
        }
        (caps::SIGNATURE_BINDING, wire::ops::SEND_RELAYED) => {
            frame
                .open::<wire::RelayedSend>()
                .ok()?
                .message
                .statement
                .header
                .statement
                .space
        }
        (caps::SIGNATURE_BINDING, wire::ops::COMMIT_RELAYED) => {
            let relayed = frame.open::<wire::RelayedCommit>().ok()?;
            relayed.commit.statement.header.statement.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::SEND_CHILD) => {
            frame
                .open::<wire::ChildSend>()
                .ok()?
                .message
                .header
                .statement
                .space
        }
        (caps::SIGNATURE_BINDING, wire::ops::SPACE_SEARCH) => {
            frame.open::<wire::SpaceSearch>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::POST_MODERATION) => {
            frame.open::<wire::PostModeration>().ok()?.post.space
        }
        (caps::SIGNATURE_BINDING, core_ops::DENIAL) => frame.open::<Denial>().ok()?.message.space,
        (caps::SIGNATURE_BINDING, wire::ops::REPORTS_READ) => {
            frame.open::<wire::ReportsRead>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, core_ops::CURSOR_READ) => frame.open::<CursorRead>().ok()?.space,
        (caps::SIGNATURE_BINDING, "space.forwarders.read") => {
            frame.open::<wire::ForwardersRead>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, crate::retention_policy::READ) => {
            frame.open::<crate::retention_policy::Read>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, "retention.policy") => {
            crate::wire::decode::<Signed<crate::retention_policy::Change>>(&frame.body)
                .ok()?
                .statement
                .policy
                .space
        }
        (caps::SIGNATURE_BINDING, wire::ops::POLICY) => {
            frame.open::<wire::PolicyChange>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::BUDGET_SETTLE) => {
            frame.open::<wire::BudgetSettle>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::JOIN_REQUEST) => {
            frame.open::<wire::JoinRequestSubmit>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::JOIN_CARD) => {
            frame.open::<wire::JoinCardRead>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, crate::compact::COMPACT) => {
            let signed: rtk_proto::Signed<crate::compact::Submit> =
                wire::decode(&frame.body).ok()?;
            signed.statement.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::READMITTERS_READ) => {
            frame.open::<wire::ReadmittersRead>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::LEAVE) => frame.open::<wire::SpaceLeave>().ok()?.space,
        (caps::SIGNATURE_BINDING, wire::ops::BRIDGE_HANDOFF) => {
            frame.open::<wire::BridgeHandoffSubmit>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::BRIDGE_HANDOFF_READ) => {
            frame.open::<wire::BridgeHandoffRead>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_PUT) => {
            frame.open::<crate::blob::BlobPut>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_SEAL) => {
            frame.open::<crate::blob::BlobSeal>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_GET) => {
            frame.open::<crate::blob::BlobGet>().ok()?.space
        }
        (caps::SIGNATURE_BINDING, wire::ops::BLOB_DELETE) => {
            frame.open::<crate::blob::BlobDelete>().ok()?.space
        }
        (caps::EVIDENCE_JOURNAL, core_ops::ATTEMPT_APPEND) => {
            frame.open::<AttemptAppend>().ok()?.space
        }
        (caps::EVIDENCE_JOURNAL, wire::ops::APPROVAL_CONSUMPTION) => {
            frame.open::<wire::ApprovalConsumptionQuery>().ok()?.space
        }
        (AUTHORITY_CAP, wire::ops::MEMBER_HOOK) => frame.open::<wire::MemberHook>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::OWN_PINGS) => frame.open::<wire::OwnPings>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::PING_HOOK) => frame.open::<wire::PingHook>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::INGEST_HOOK) => frame.open::<wire::IngestHook>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::WEBHOOK_GET) => frame.open::<wire::WebhookGet>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::WEBHOOK_DECLARE) => {
            frame.open::<wire::WebhookDeclare>().ok()?.space
        }
        (AUTHORITY_CAP, wire::ops::NOTIFY_DECLARE) => {
            frame.open::<wire::NotifyDeclare>().ok()?.space
        }
        (AUTHORITY_CAP, wire::ops::GRANT_FENCE) => frame.open::<wire::GrantFence>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::WEBHOOK_REMOVE) => {
            frame.open::<wire::WebhookRemove>().ok()?.space
        }
        (AUTHORITY_CAP, wire::ops::NOTIFY_REMOVE) => frame.open::<wire::NotifyRemove>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::NOTIFY_GET) => frame.open::<wire::NotifyGet>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::BRIDGE_DECLARE) => {
            frame.open::<wire::BridgeDeclare>().ok()?.space
        }
        (AUTHORITY_CAP, wire::ops::BRIDGE_REMOVE) => frame.open::<wire::BridgeRemove>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::BRIDGE_GET) => frame.open::<wire::BridgeGet>().ok()?.space,
        (AUTHORITY_CAP, wire::ops::AUTHORITY_HEADS) => {
            frame.open::<wire::AuthorityHeadsRead>().ok()?.space
        }
        (AUTHORITY_CAP, wire::ops::LINK_DIAGNOSTIC) => {
            frame.open::<wire::LinkDiagnosticRead>().ok()?.space
        }
        (AUTHORITY_CAP, wire::ops::IDENTITY_MEMBERSHIP) => {
            frame
                .open::<wire::IdentityMembership>()
                .ok()?
                .permission
                .statement
                .space
        }
        // A member's read of another principal's identity journal through a space goes to the
        // space's sequencer, which holds the roster that authorizes it (§4.6, §18.1).
        (AUTHORITY_CAP, wire::ops::IDENTITY_LOG) => {
            frame.open::<wire::IdentityLogRead>().ok()?.space?
        }
        (AUTHORITY_CAP, wire::ops::CHECK_PROJECTION) => {
            frame
                .open::<wire::CheckProjection>()
                .ok()?
                .sources
                .first()?
                .space
        }
        (AUTHORITY_CAP, wire::ops::PROJECTION_BURN) => {
            frame.open::<wire::ProjectionBurn>().ok()?.target.space
        }
        (AUTHORITY_CAP, wire::ops::BURN) => {
            frame
                .open::<wire::BurnSubmit>()
                .ok()?
                .request
                .statement
                .target
                .space
        }
        (AUTHORITY_CAP, wire::ops::REVOKE) => match frame.open::<wire::RevokeSubmit>().ok()?.target
        {
            rtk_proto::RevocationTarget::Secret { space, .. }
            | rtk_proto::RevocationTarget::SecretThrough { space, .. } => space,
            _ => return None,
        },
        _ => return None,
    };
    Some(vec![space])
}

/// The caller's rights in `space`, refusing a non-member with the uniform not-found.
pub(crate) async fn member_of<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
) -> BrokerResult<BTreeSet<rtk_policy::Right>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let retry = DurationMs::from_millis(shared.limits.retry_after_ms);
    let caller_owned = caller.clone();
    ask(retry, handle(shared, space), |reply| Command::Rights {
        caller: caller_owned,
        reply,
    })
    .await
}

/// Rights repairs journal gaps through the actor. If a hold began
/// between that check and the lock, let the actor refresh again.
async fn file_access<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
) -> BrokerResult<(
    tokio::sync::OwnedMutexGuard<()>,
    BTreeSet<rtk_policy::Right>,
)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_serving()?;
    loop {
        let rights = member_of(shared, caller, space).await?;
        let guard = shared.blobs.deadlines(space).lock_owned().await;
        if !shared.journals.needs_repair(rtk_proto::Scope::Space(space)) {
            return Ok((guard, rights));
        }
    }
}

/// Check a child request's proof of its parent sequenced by another broker (§6.4: across
/// brokers, ancestry is checked against a signed receipt): the parent's sequencer annotation,
/// signed by this broker or a pinned peer, or with a key one of them replaced and that had vouched
/// for it, or held here in the journal of a server this one followed (§18.4), names the digest of the parent's header, which names
/// the parent request this child declares. The parent's ancestry digest and hop count come from
/// that header.
async fn verify_parent<P, J>(
    shared: &Arc<Shared<P, J>>,
    child: &rtk_proto::PublicHeader,
    proof: wire::ParentProof,
) -> BrokerResult<rtk_delivery::ParentAncestry>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if child.kind != rtk_types::Kind::Request || child.space == proof.header.statement.space {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let mut keys = vec![shared.keys.verifying_key()];
    if let Some(federation) = &shared.federation {
        keys.extend(federation.peer_keys());
    }
    let parent = proof.header.statement.clone();
    let declared = child.parent_request;
    let of = &proof.annotation.statement;
    // A server lost since signed with a key that nobody here pins. Its journal is here.
    let held = match shared
        .journals
        .primary
        .read_space_from(of.space, of.seq, 1)
        .await
    {
        Ok(items) => items.iter().any(|item| {
            item.seq == of.seq
                && matches!(wire::LogRecord::decode(&item.ciphertext),
                    Ok(wire::LogRecord::Message(message))
                        if message.header.digest().is_ok_and(|digest| digest == of.header_digest))
        }),
        Err(rtk_store::StoreError::Refused(_)) => false,
        Err(error) => return Err(error.into()),
    };
    let checking = shared.clone();
    run_compute(shared, move || {
        let signed = held
            || keys.iter().any(|key| proof.annotation.verify(key).is_ok())
            || replaced_key_vouched(&checking, &proof)?;
        let annotation = &proof.annotation.statement;
        if !signed
            || annotation.header_digest != proof.header.digest()?
            || annotation.space != proof.header.statement.space
            || proof.header.statement.kind != rtk_types::Kind::Request
            || Some(proof.header.statement.request_id) != declared
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        Ok(())
    })
    .await?;
    Ok(rtk_delivery::ParentAncestry {
        request: parent.request_id,
        digest: parent.ancestry_digest,
        hop_count: parent.hop_count,
    })
}

/// Whether a key that this broker or a pinned peer replaced signed `proof`'s annotation before that.
fn replaced_key_vouched<P, J>(
    shared: &Shared<P, J>,
    proof: &wire::ParentProof,
) -> BrokerResult<bool> {
    if proof.vouched.is_empty() {
        return Ok(false);
    }
    let paths: Vec<crate::cut::CutProof> = wire::decode(&proof.vouched)?;
    Ok(crate::cut::vouches(&paths, &proof.annotation, |key| {
        shared
            .keys
            .retired()
            .find(|change| change.previous == *key)
            .cloned()
            .or_else(|| shared.journals.former.change_from(key))
            .or_else(|| shared.federation.as_ref()?.change_from(key))
    }))
}

/// The sender of a relayed send or commit in `space` (§5.1), authenticated as its session would be: a current
/// credential and a certificate its home still accepts. The file carrier proves neither.
async fn relayed_sender<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    session: &Session,
    space: SpaceId,
    (certificate, credential): (
        Signed<rtk_proto::DeviceCertificate>,
        Signed<rtk_proto::PrincipalCredential>,
    ),
) -> BrokerResult<Caller>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let now = shared.now();
    let named = certificate.statement.clone();
    let presented = &credential.statement;
    let (verified, home_probationary) = if let Some(federation) = shared
        .federation
        .as_ref()
        .filter(|federation| federation.home_of(presented.org).is_some())
    {
        let sender = (named.principal, named.device);
        if crate::space::listed(shared, sender, space)
            .await?
            .is_none_or(|entry| entry.certificate != certificate)
        {
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
        let verified = verify_origin(shared, &certificate, &credential, shared.now(), true).await?;
        let _place = session.peer_slots.reserve(&shared.limits)?;
        let probationary = federation
            .check_relay(certificate.clone(), credential.clone())
            .await?;
        (verified, probationary)
    } else {
        let verified = verify_credential(shared, &credential, now).await?;
        if verified != *presented || verified.principal_id != named.principal {
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
        // A device may be heard of here for the first time through its courier.
        let asker = crate::limits::Subject::Principal(session.caller.principal);
        enlist(shared, sessions, asker, &named).await?;
        verify_certificate(shared, &certificate, &verified, now, false).await?;
        if shared.is_revoked(named.principal, named.device).await? {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        (verified, false)
    };
    if verified != *presented || verified.expiry <= shared.now() {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    let probationary = home_probationary
        || shared
            .probationary(verified.org, verified.principal_id)
            .await?;
    Ok(Caller {
        device: named.device,
        principal: named.principal,
        org: verified.org,
        key: named.device_key,
        probationary,
        certificate,
        credential,
    })
}

/// The sender of a message is the caller, and signed its header.
async fn check_header<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    header: &rtk_proto::SignedHeader,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if header.statement.sender_device != caller.device {
        return Err(BrokerError::refused(Outcome::SignatureInvalid));
    }
    let key = caller.key;
    let checked = header.clone();
    run_compute(shared, move || {
        checked
            .verify(&key)
            .map(|_| ())
            .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))
    })
    .await
}

/// The cleartext framing of an MLS message sent under `header`, which it authenticates.
pub(crate) fn envelope_of(
    header: &rtk_proto::SignedHeader,
    mls: &[u8],
) -> BrokerResult<crate::mls::Envelope> {
    let envelope = crate::mls::read_envelope(mls)?;
    if envelope.space != header.statement.space
        || envelope.authenticated_data != header.aad()?
        || (envelope.sender == Some(crate::mls::SenderType::NewMemberCommit)
            && envelope.content_type != crate::mls::ContentType::Commit)
    {
        return Err(BrokerError::refused(Outcome::SignatureInvalid));
    }
    Ok(envelope)
}

/// Parallel preparation of a submission (§15.1): the header must be the sender's own, signed by
/// its device key (checked on the compute pool), and bound to the MLS ciphertext as its AAD;
/// the cleartext MLS framing must name the header's space.
async fn prepare<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    header: &rtk_proto::SignedHeader,
    mls: &[u8],
) -> BrokerResult<crate::mls::Envelope>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    check_header(shared, caller, header).await?;
    envelope_of(header, mls)
}

/// The join-consents a commit carries (§4.3): none, or one for each device it adds, in the
/// order of its adds, each signed with that device's key for the commit's space (checked on the
/// compute pool). Anything else is refused, so a roster keeps only consents its devices signed
/// for the space.
async fn check_consents<P, J>(
    shared: &Arc<Shared<P, J>>,
    commit: &wire::MembershipCommit,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if commit.consents.is_empty() {
        return Ok(());
    }
    if commit.consents.len() != commit.adds.len() {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    let space = commit.header.statement.space;
    let pairs: Vec<_> = commit
        .adds
        .iter()
        .map(|cert| cert.statement.device_key)
        .zip(commit.consents.iter().cloned())
        .collect();
    run_compute(shared, move || {
        for (key, consent) in &pairs {
            if consent.verify(key)?.space != space {
                return Err(BrokerError::refused(Outcome::SignatureInvalid));
            }
        }
        Ok(())
    })
    .await
}

/// A saturated or stalled actor cannot tell a stranger that this space
/// exists. Only an affirmative reader decision may proceed to the page.
async fn reader<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
    after: Seq,
    deadline: tokio::time::Instant,
) -> BrokerResult<Recipient>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Check the stored roster before queueing at an actor. A stranger
    // cannot distinguish a full private mailbox from an absent space.
    // The actor still authorizes the actual read or subscription.
    let check = async {
        crate::space::stored_reader(&shared.journals.primary, caller, space, after).await?;
        membership_at(shared, caller, space, after).await
    };
    match tokio::time::timeout_at(deadline, check).await {
        Err(_) | Ok(Err(BrokerError::Overloaded { .. })) => {
            Err(BrokerError::refused(Outcome::TargetUnavailable))
        }
        Ok(result) => result,
    }
}

fn membership_at<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    space: SpaceId,
    after: Seq,
) -> impl Future<Output = BrokerResult<Recipient>> + use<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let caller = caller.clone();
    let retry = DurationMs::from_millis(shared.limits.retry_after_ms);
    ask(retry, handle(shared, space), move |reply| Command::Member {
        caller,
        after,
        reply,
    })
}

async fn log_head(primary: &impl PrimaryStore, space: SpaceId) -> BrokerResult<Seq> {
    let state = primary
        .read_register(space, crate::journal::space_state_key())
        .await?
        .ok_or_else(BrokerError::not_found)?;
    let state: crate::journal::SpaceState = wire::decode(&state)?;
    Ok(Seq(state.next_seq.0.saturating_sub(1)))
}

/// Read a space by cursor (§5): allowed even when the broker is fail-closed (§19).
async fn cursor_read<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    read: CursorRead,
    e1_selected: bool,
    held: &Held<'_>,
    joins: bool,
) -> BrokerResult<Vec<Frame>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    check_cursor(read.after)?;
    let recipient = reader(shared, caller, read.space, read.after, held.local_deadline).await?;
    held.visibility.established().await;
    let max = usize::try_from(read.max)
        .unwrap_or(usize::MAX)
        .clamp(1, shared.limits.catch_up_page);
    let from = Seq(read.after.0.saturating_add(1)).max(recipient.joined_at);
    // Sample the durable head before the rows. A concurrent append
    // can then advance the answer only if this page actually read it.
    // Burned rows can be absent, and a restored broker must still be
    // able to report a head behind the reader's cursor (§4.6, §19).
    let end = log_head(&shared.journals.primary, read.space).await?;
    // A zero-item read asks only for the authorized high-water mark (§21.5).
    // It must never send a delivery into the caller's ordinary receive loop.
    let items = if read.max == 0 {
        Vec::new()
    } else {
        shared
            .journals
            .primary
            .read_space_from(read.space, from, max)
            .await?
    };
    // Authorize the actual snapshot, including a head-only read. A
    // removal can commit between the initial lookup and either query.
    // A later removal can only follow every row now in hand.
    let current = membership_at(shared, caller, read.space, read.after).await?;
    if current.joined_at != recipient.joined_at {
        return Err(BrokerError::refused(Outcome::TargetUnavailable));
    }
    let recipient = current;
    let mut end = recipient.until.map_or(end, |until| until.min(end));
    // Fewer than it asked for: there is nothing more to read.
    let mut whole = items.len() < max;
    let recovery_burns = if shared.journals.mode() == crate::journal::ServingMode::FailClosed
        || shared
            .journals
            .needs_repair(rtk_proto::Scope::Space(read.space))
    {
        let requested = items.iter().map(|item| item.seq).collect();
        Some(
            shared
                .journals
                .journaled_burns(read.space, &requested)
                .await?,
        )
    } else {
        None
    };
    // One read answers at most a response body's worth of records (always at least one); the
    // reader continues from `through`, so a read never amplifies into an unbounded response.
    let budget = shared.limits.max_body_bytes;
    let mut last_read = None;
    let mut size = 0usize;
    let mut wanted = Vec::new();
    for item in items {
        if recipient.until.is_some_and(|until| item.seq > until) {
            whole = true;
            break;
        }
        if size >= budget {
            whole = false;
            break;
        }
        size = size.saturating_add(item.ciphertext.len());
        last_read = Some(item.seq);
        let record = LogRecord::decode(&item.ciphertext)?;
        let class = classify(&record, item.seq, recipient).negotiated(joins);
        let last = ends_stay(&record, item.seq, recipient);
        let burned = recovery_burns
            .as_ref()
            .is_some_and(|burns| burns.contains(&item.seq));
        if class != ViewClass::Skip && !burned {
            wanted.push((item.seq, item.generation, record, class));
        }
        if last {
            (whole, end) = (true, item.seq);
            break;
        }
    }
    let through = if whole {
        last_read.map_or(end, |last| last.max(end))
    } else {
        last_read.unwrap_or(read.after)
    };
    if recovery_burns.is_none() && !wanted.is_empty() {
        let seqs = wanted.iter().map(|(seq, ..)| *seq).collect();
        let allowed = delivery_allowed(shared, read.space, seqs, recipient).await?;
        wanted = wanted
            .into_iter()
            .zip(allowed)
            .filter_map(|((seq, generation, record, _), class)| {
                let class = class.negotiated(joins);
                (class != ViewClass::Skip).then_some((seq, generation, record, class))
            })
            .collect();
    }
    let space = read.space;
    let keys = shared.keys.clone();
    let wanted = Arc::new(wanted);
    let mut frames = run_compute(shared, move || {
        let signer = keys.signer();
        let mut frames = Vec::new();
        for (seq, generation, record, class) in wanted.iter() {
            if let Some(frame) = frame(&signer, space, *seq, *generation, record, *class)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    })
    .await?;
    // The signed selection is a ceiling. The primary can lose its quorum mid-session.
    let e1_available = if read.max == 0 {
        shared
            .journals
            .primary
            .primary_durability()
            .await
            .ok()
            .map(|d| e1_selected && d.supports_e1())
    } else {
        None
    };
    frames.push(Frame::wrap(
        0,
        &CursorEnd {
            e1_available,
            space: read.space,
            through,
        },
    )?);
    Ok(frames)
}

/// Decode the frame a WSS message or HTTPS body carries before a session exists.
pub(crate) fn decode_frame(bytes: &[u8], max: usize) -> BrokerResult<Frame> {
    Ok(Frame::decode(bytes, max)?)
}

/// The `session.close` frame closing a session with `outcome`.
pub(crate) fn close_frame(outcome: Outcome) -> Option<Frame> {
    Frame::wrap(
        0,
        &SessionClose {
            reason: Some(outcome),
        },
    )
    .ok()
}

/// The `session.ready` frame.
pub(crate) fn ready_frame(session: &Session) -> BrokerResult<Frame> {
    Ok(Frame::wrap(
        0,
        &SessionReady {
            session: session.id,
            expires: session.expires,
            probationary: session.caller.probationary,
        },
    )?)
}

/// Decode an RCE value bounded by its length.
pub(crate) fn decode_body<T: serde::de::DeserializeOwned + serde::Serialize>(
    bytes: &[u8],
) -> BrokerResult<T> {
    decode(bytes)
}
