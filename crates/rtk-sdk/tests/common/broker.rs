//! A small in-test broker: `rtk-delivery`'s sequencer machine decides acceptance and
//! deduplication, `rtk-store` persists the space log and claims and runs the journal-first
//! commit of execution evidence, and sessions authenticate with the device's proof of
//! possession and send session-key-signed frame batches. It serves in-memory transports and,
//! for the WSS binding, real TLS on loopback. `broker_wss.rs` also checks that binding against
//! the real broker.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use futures::{SinkExt, StreamExt};
use rtk_broker::wire::{Notice, NoticeDeliver, SpaceCreate, SpaceCreated};
use rtk_crypto::{
    BrokerFrankingKey, ComputePool, FrankingContext, SeededRng, SigningKey, VerifyingKey,
};
use rtk_delivery::{
    ClaimCoordinator, QuorumStatus, SendRequest, Sequencer, SequencerConfig, SequencerDecision,
};
use rtk_env::Clock;
use rtk_proto::{
    AttemptAck, AttemptAppend, BrokerChallenge, BrokerId, CapabilityOffer, ClientHello, CursorEnd,
    DedupKey, Deliver, DeliveryAnnotation, Denial, EvidenceEvent, Frame, FrameBatch,
    FrameTransport, Issuer, JournalEntry, MAX_FRAME_LEN, MemoryTransport, Overloaded, Receipt,
    ReceiptKind, ReceiptSubject, Receipts, Refused, Scope, SendAccepted, SendMessage, SessionClose,
    SessionId, SessionProve, SessionReady, SessionResume, Signed, StateChange, TransportError,
};
use rtk_sdk::{Connector, SessionBatch};
use rtk_store::{
    AppendOutcome, ApplyFuture, ApplyTxn, JournalApplier, JournalStore, PrimaryStore, SeqClaim,
    SequencedTxn, SequencerLease, StoreError,
};
use rtk_types::{
    DeviceId, DurationMs, EffectClass, Generation, HasOutcome, MessageRef, OpClass, Outcome,
    RequestId, Seq, SpaceId, WakeLevel,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

const SESSION_QUEUE: usize = 256;

fn accept_all<T>(_: &mut T) -> ApplyFuture<'_> {
    Box::pin(async { Ok(()) })
}

fn apply_nothing<'a, T>(_: &'a mut T, _: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async { Ok(()) })
}

struct SpaceLog {
    sequencer: Sequencer,
    epoch: u64,
    senders: BTreeMap<Seq, DeviceId>,
    effects: BTreeMap<RequestId, EffectClass>,
    claims: BTreeMap<RequestId, ClaimCoordinator>,
    /// The connected devices of those a request names that have not declined it (§6.6).
    willing: BTreeMap<RequestId, BTreeSet<DeviceId>>,
    last_at: rtk_types::Timestamp,
    wake_starts: BTreeMap<DeviceId, rtk_types::Timestamp>,
}

#[derive(Default)]
struct HeldAnswers {
    page: Option<(rtk_types::PrincipalId, u64)>,
    space: Option<SpaceId>,
    answers: Vec<(u64, Frame)>,
}

struct SessionHandle {
    cursor_reads: BTreeSet<SpaceId>,
    selected_e1: bool,
    device: DeviceId,
    principal: rtk_types::PrincipalId,
    outbound: mpsc::Sender<Frame>,
    spaces: BTreeSet<SpaceId>,
}

/// What a session of `principal` receives of `deliver`: everything when the message's audience
/// includes it, its authenticated header alone otherwise (§6.3 audience routing).
fn routed(deliver: &Deliver, principal: rtk_types::PrincipalId) -> Deliver {
    match &deliver.header.statement.audience {
        rtk_proto::Audience::Principals(audience) if !audience.contains(&principal) => Deliver {
            annotation: deliver.annotation.clone(),
            header: deliver.header.clone(),
            mls: Vec::new(),
        },
        _ => deliver.clone(),
    }
}

#[derive(Default)]
struct State {
    send_audit: BTreeMap<rtk_types::HeaderDigest, rtk_proto::SendAudit>,
    spaces: BTreeMap<SpaceId, SpaceLog>,
    sessions: BTreeMap<u64, SessionHandle>,
}

/// What a broker that lost or changed part of a space's record says instead of what it sequenced.
#[derive(Default)]
struct Told {
    omit_resume: bool,
    resumes: usize,
    omit_report: Option<Seq>,
    kept_reads: Vec<u64>,
    kept_probe: Option<OverloadProbe<u64>>,
    silent_kept: bool,
    lost_through: Option<u64>,
    kept_denials: Vec<Denial>,
    silent_reads: bool,
    report_probe: Option<(DeviceId, Seq, OverloadProbe<()>)>,
    read_probe: Option<OverloadProbe<rtk_proto::CursorRead>>,
    omit_next_read: bool,
    readers: BTreeSet<u64>,
    departed: Option<(DeviceId, Seq)>,
    unrelated_end: bool,
    after_page: Option<Notice>,
    /// Its record ends here.
    end: Option<Seq>,
    /// What it sends for a position: another notice, or nothing.
    instead: BTreeMap<Seq, Option<NoticeDeliver>>,
    /// The positions whose message is sent as its header alone.
    bare: BTreeSet<Seq>,
    /// Preserve signed joins on cursor reads as well as live delivery.
    joined: BTreeSet<Seq>,
}

/// Route the same signed decision on live delivery and replay.
fn delivery_frame(
    deliver: &Deliver,
    recipient: rtk_types::PrincipalId,
    joined: bool,
    key: &SigningKey,
) -> Frame {
    let delivery = routed(deliver, recipient);
    let header = &delivery.header.statement;
    if joined && header.wake_targets.contains(&recipient) {
        let join = Signed::sign(
            rtk_proto::WakeJoin {
                wake_window: None,
                message: delivery.annotation.statement.message_ref(),
                recipient,
                level: header.wake_requested,
            },
            key,
        )
        .unwrap();
        Frame::wrap(0, &rtk_proto::JoinedDelivery { delivery, join }).unwrap()
    } else {
        Frame::wrap(0, &delivery).unwrap()
    }
}

type BlobChunkKey = (SpaceId, [u8; 32], u32);

struct OverloadProbe<T> {
    retry_after: Option<DurationMs>,
    attempts: mpsc::Sender<(std::time::Instant, T)>,
}

impl<T> OverloadProbe<T> {
    fn new(delay: DurationMs) -> (Self, mpsc::Receiver<(std::time::Instant, T)>) {
        let (attempts, rx) = mpsc::channel(SESSION_QUEUE);
        (
            Self {
                retry_after: Some(delay),
                attempts,
            },
            rx,
        )
    }

    fn observe(&mut self, request: T) -> Option<Overloaded> {
        self.attempts
            .try_send((std::time::Instant::now(), request))
            .unwrap();
        self.retry_after
            .take()
            .map(|retry_after| Overloaded { retry_after })
    }
}

struct Inner<P, J> {
    blobs: StdMutex<BTreeMap<BlobChunkKey, Vec<u8>>>,
    burn_pages:
        StdMutex<BTreeMap<SpaceId, std::result::Result<rtk_broker::burn_feed::Page, Outcome>>>,
    key: SigningKey,
    id: BrokerId,
    franking: BrokerFrankingKey,
    primary: P,
    journal: J,
    compute: Arc<ComputePool>,
    clock: Arc<dyn Clock>,
    state: tokio::sync::Mutex<State>,
    tasks: StdMutex<JoinSet<()>>,
    next_session: AtomicU64,
    replication_lag: AtomicBool,
    drop_next_acceptance: AtomicBool,
    unknown_next_acceptance: AtomicBool,
    withhold_evidence: AtomicBool,
    /// Whether it answers for the authority feeds, and then as if nothing had ended.
    silent_feeds: AtomicBool,
    /// Whether what it says of the feeds leaves out the head of the burns.
    halved_feeds: AtomicBool,
    /// The devices whose own clock dates what they are told of the feeds.
    flattered: StdMutex<BTreeMap<DeviceId, rtk_env::ManualClock>>,
    /// Whether endpoints may replay the journal in their session, and the requests a restore
    /// marked `evidence-gap`.
    serve_evidence: AtomicBool,
    gaps: StdMutex<BTreeSet<rtk_types::RequestId>>,
    /// What it shows endpoints in place of its evidence journal.
    shown_journal: StdMutex<Option<Vec<rtk_proto::JournalEntry>>>,
    after_attempt: StdMutex<Option<(super::OffClock, DurationMs)>>,
    /// A broker that does not fence results (hostile or faulty), so endpoints' own checks show.
    unfenced_results: AtomicBool,
    accepted: AtomicU64,
    searches: AtomicU64,
    receipts: AtomicU64,
    /// Whether receipts reach the sender of the message they are about, as a real broker has it.
    forward_receipts: AtomicBool,
    overload_sends: AtomicU64,
    retry_after: StdMutex<Option<DurationMs>>,
    trouble: StdMutex<Option<Outcome>>,
    ungranted_wakes: AtomicU64,
    joined_wakes: AtomicU64,
    offers_joins: AtomicBool,
    async_only: AtomicBool,
    /// By operation.
    answers: StdMutex<BTreeMap<&'static str, Answer>>,
    /// What the next questions about a quorum wake are answered; met, once this is used up.
    quorum_answers:
        StdMutex<std::collections::VecDeque<Result<rtk_broker::quorum::QuorumDecision, Outcome>>>,
    fence_next: AtomicU64,
    refuse_after_acceptance: AtomicBool,
    told: StdMutex<BTreeMap<SpaceId, Told>>,
    /// How many more cursor reads of a space are refused.
    unreadable: StdMutex<BTreeMap<SpaceId, u64>>,
    /// How many more resumes of a space are refused, with everything else they name.
    busy: StdMutex<BTreeMap<SpaceId, u64>>,
    resume_probe: StdMutex<Option<OverloadProbe<SessionResume>>>,
    /// Reports to refuse, by the space they are about.
    unreported: StdMutex<BTreeMap<SpaceId, (u64, Outcome)>>,
    denial_refusals: StdMutex<BTreeMap<MessageRef, u64>>,
    /// The messages whose receipts were taken.
    reported: StdMutex<BTreeSet<(SpaceId, Seq)>>,
    send_attempts: AtomicU64,
    hold_overloads: AtomicBool,
    /// The devices no commit may say it removes, and how many such commits were refused.
    kept: StdMutex<BTreeSet<DeviceId>>,
    refused_removals: AtomicU64,
    keys: StdMutex<BTreeMap<DeviceId, VerifyingKey>>,
    /// The principals whose identity journals were read, in order, with the org each read named
    /// and the position it read after.
    identity_reads: StdMutex<Vec<rtk_broker::wire::IdentityLogRead>>,
    held_answers: StdMutex<HeldAnswers>,
    /// The key that signs identity-journal receipts and pages, when not this broker's.
    identity_signer: StdMutex<Option<SigningKey>>,
    /// The identity-journal pages this broker answers with.
    journal_pages: StdMutex<JournalPage>,
    /// The identity journal of one principal, where it answers with [`JournalPage::Kept`].
    kept_journal: StdMutex<Vec<rtk_broker::wire::IdentityLogEntry>>,
    /// The peers in the directory this broker signs.
    peers: StdMutex<Vec<rtk_broker::wire::PeerKey>>,
    /// What every search of a transparent space finds.
    found: StdMutex<Vec<rtk_broker::wire::FoundPost>>,
}

/// The identity-journal pages the in-test broker answers with: each read gets one genuine entry
/// after the position it reads after, in a page as the broker holding the journal signs it, or
/// as a broker on the way that does not hold the journal could change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalPage {
    /// One delayed signed answer from the home, then normal service.
    SlowOnce,
    /// The page, its progress signed.
    Genuine,
    EmptyProgress,
    /// Leave the second request pending so that a caller can cancel the read.
    StallAfterFirst,
    /// No entries and no progress, claiming to cover through `through`.
    EmptyUnsigned {
        through: u64,
    },
    /// The page claiming to cover through `through`, under its own signed progress.
    Inflated {
        through: u64,
    },
    /// The page claiming to cover through `through`, under progress for that signed with a key
    /// nobody names.
    Forged {
        through: u64,
    },
    /// What the devices of one principal submitted, in that order. Only here this broker takes any of
    /// it, and like the shipped one it does not judge whether a change counts.
    Kept,
    /// Like [`JournalPage::Kept`], but the pages stay empty: it takes what the devices submit, and
    /// shows it to nobody.
    Withheld,
}

/// What a test has this broker answer a device to a request it does not know itself: the body of the
/// answer, or the refusal.
pub type Answer =
    Box<dyn Fn(DeviceId, VerifyingKey, &Frame) -> Result<Vec<u8>, Outcome> + Send + Sync>;

/// The in-test broker.
pub struct TestBroker<P, J> {
    inner: Arc<Inner<P, J>>,
}

impl<P, J> Clone for TestBroker<P, J> {
    fn clone(&self) -> Self {
        TestBroker {
            inner: self.inner.clone(),
        }
    }
}

impl<P, J> TestBroker<P, J>
where
    P: PrimaryStore + JournalApplier + Send + Sync + 'static,
    J: JournalStore + Send + Sync + 'static,
{
    pub fn new(
        key: SigningKey,
        primary: P,
        journal: J,
        clock: Arc<dyn Clock>,
        compute: Arc<ComputePool>,
    ) -> Self {
        let id = BrokerId::from_key(&key.verifying_key());
        TestBroker {
            inner: Arc::new(Inner {
                blobs: StdMutex::new(BTreeMap::new()),
                burn_pages: StdMutex::new(BTreeMap::new()),
                franking: BrokerFrankingKey::generate(&mut SeededRng::from_u64(77)),
                key,
                id,
                primary,
                journal,
                compute,
                clock,
                state: tokio::sync::Mutex::new(State::default()),
                tasks: StdMutex::new(JoinSet::new()),
                next_session: AtomicU64::new(1),
                replication_lag: AtomicBool::new(false),
                drop_next_acceptance: AtomicBool::new(false),
                unknown_next_acceptance: AtomicBool::new(false),
                withhold_evidence: AtomicBool::new(false),
                silent_feeds: AtomicBool::new(false),
                halved_feeds: AtomicBool::new(false),
                flattered: StdMutex::default(),
                serve_evidence: AtomicBool::new(false),
                gaps: StdMutex::new(BTreeSet::new()),
                shown_journal: StdMutex::new(None),
                after_attempt: StdMutex::new(None),
                unfenced_results: AtomicBool::new(false),
                accepted: AtomicU64::new(0),
                searches: AtomicU64::new(0),
                receipts: AtomicU64::new(0),
                forward_receipts: AtomicBool::new(false),
                overload_sends: AtomicU64::new(0),
                retry_after: StdMutex::default(),
                trouble: StdMutex::new(None),
                ungranted_wakes: AtomicU64::new(0),
                joined_wakes: AtomicU64::new(0),
                offers_joins: AtomicBool::new(false),
                async_only: AtomicBool::new(false),
                answers: StdMutex::default(),
                quorum_answers: StdMutex::default(),
                fence_next: AtomicU64::new(0),
                refuse_after_acceptance: AtomicBool::new(false),
                told: StdMutex::default(),
                unreadable: StdMutex::default(),
                busy: StdMutex::default(),
                resume_probe: StdMutex::default(),
                unreported: StdMutex::default(),
                denial_refusals: StdMutex::default(),
                reported: StdMutex::default(),
                send_attempts: AtomicU64::new(0),
                hold_overloads: AtomicBool::new(false),
                kept: StdMutex::default(),
                refused_removals: AtomicU64::new(0),
                keys: StdMutex::new(BTreeMap::new()),
                identity_reads: StdMutex::new(Vec::new()),
                held_answers: Default::default(),
                identity_signer: StdMutex::new(None),
                journal_pages: StdMutex::new(JournalPage::Genuine),
                kept_journal: StdMutex::new(Vec::new()),
                peers: StdMutex::new(Vec::new()),
                found: StdMutex::new(Vec::new()),
            }),
        }
    }

    /// Let endpoints replay the evidence journal in their own session, as the shipped broker does.
    pub fn serve_evidence(&self) {
        self.inner.serve_evidence.store(true, Ordering::SeqCst);
    }

    /// Mark a request as a restore without a complete evidence journal does (§19 step 4).
    pub fn mark_evidence_gap(&self, request: rtk_types::RequestId) {
        self.inner.gaps.lock().unwrap().insert(request);
    }

    /// Journal `event` as the broker does for a client that dies before it sends anything else.
    pub async fn journal_evidence(&self, space: SpaceId, event: EvidenceEvent) {
        let reply = self
            .evidence(
                0,
                AttemptAppend {
                    space,
                    event,
                    approvals_through: None,
                },
            )
            .await;
        assert!(!reply.is::<Refused>(), "the journal takes the event");
    }

    /// Show endpoints a journal of its own signing that never had what `left_out` names.
    pub async fn show_a_journal_without(&self, space: SpaceId, left_out: rtk_types::RequestId) {
        self.omit(space, |request, _| request == left_out).await;
    }

    pub async fn omit(
        &self,
        space: SpaceId,
        missing: impl Fn(rtk_types::RequestId, Option<rtk_types::AttemptId>) -> bool,
    ) {
        let mut head = rtk_proto::JournalHead::genesis(Scope::Space(space));
        let mut entries = Vec::new();
        for entry in self.evidence_entries(space).await {
            let (request, attempt) = match EvidenceEvent::from_body(entry.body()).unwrap() {
                EvidenceEvent::Attempt(event) => (
                    event.record().statement.request_id,
                    Some(event.record().statement.attempt_id),
                ),
                EvidenceEvent::Outcome(outcome) => (
                    outcome.statement.request_id,
                    Some(outcome.statement.attempt_id),
                ),
                EvidenceEvent::Reconciliation(record) => (
                    record.statement.request_id,
                    Some(record.statement.attempt_id),
                ),
                EvidenceEvent::ApprovalConsumption(consumption) => (consumption.request_id, None),
            };
            if !missing(request, attempt) {
                let entry = rtk_proto::JournalEntry::after(
                    &head,
                    entry.generation(),
                    entry.dedup_key(),
                    entry.body().to_vec(),
                )
                .unwrap();
                head = entry.head();
                entries.push(entry);
            }
        }
        self.show_journal(entries);
    }

    /// Show endpoints `entries` as the whole journal.
    pub fn show_journal(&self, entries: Vec<rtk_proto::JournalEntry>) {
        *self.inner.shown_journal.lock().unwrap() = Some(entries);
    }

    async fn claim_generations(&self, space: SpaceId) -> BTreeMap<RequestId, Generation> {
        self.inner
            .state
            .lock()
            .await
            .spaces
            .get(&space)
            .map(|log| {
                log.claims
                    .iter()
                    .map(|(request, claim)| (*request, claim.next_generation()))
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn evidence_page(
        &self,
        query: &rtk_broker::endpoint_evidence::SyncRequest,
    ) -> rtk_broker::endpoint_evidence::EvidencePage {
        let scope = Scope::Space(query.space);
        let shown = self.inner.shown_journal.lock().unwrap().clone();
        let (entries, head) = match shown {
            Some(entries) => {
                let head = entries.last().unwrap().head();
                let mut entries = entries;
                entries.retain(|entry| entry.position() > query.after);
                (entries, head)
            }
            None => {
                let journal = &self.inner.journal;
                let entries = journal.read_from(scope, query.after + 1, 128).await;
                (entries.unwrap(), journal.head(scope).await.unwrap())
            }
        };
        rtk_broker::endpoint_evidence::EvidencePage {
            entries,
            head: Signed::sign(
                rtk_broker::endpoint_evidence::EvidenceHead {
                    space: query.space,
                    nonce: query.nonce,
                    head,
                    at: self.inner.clock.now(),
                    claims: self.claim_generations(query.space).await,
                    gaps: self.inner.gaps.lock().unwrap().clone(),
                },
                &self.inner.key,
            )
            .unwrap(),
        }
    }

    /// Script authenticated native burn pages and per-space failures (PRD §8.5).
    pub fn burn_sync_page(
        &self,
        space: SpaceId,
        page: std::result::Result<rtk_broker::burn_feed::Page, Outcome>,
    ) {
        self.inner.burn_pages.lock().unwrap().insert(space, page);
    }
    pub fn burn_sync_query(&self, space: SpaceId) -> Option<rtk_broker::burn_feed::Query> {
        self.inner
            .burn_pages
            .lock()
            .unwrap()
            .get(&space)?
            .as_ref()
            .ok()
            .map(|page| page.query.clone())
    }

    pub fn key(&self) -> VerifyingKey {
        self.inner.key.verifying_key()
    }

    /// The principals whose identity journals were read since the last call, in order, with
    /// the org each read named and the position it read after.
    pub fn take_identity_reads(
        &self,
    ) -> Vec<(rtk_types::PrincipalId, Option<rtk_types::OrgId>, u64)> {
        self.take_log_requests()
            .into_iter()
            .map(|r| (r.principal, r.org, r.after))
            .collect()
    }

    pub fn take_log_requests(&self) -> Vec<rtk_broker::wire::IdentityLogRead> {
        std::mem::take(&mut *self.inner.identity_reads.lock().unwrap())
    }

    /// Keep only the selected member response and optional space acceptance.
    /// The session continues processing other frames until release.
    pub fn hold_answers(
        &self,
        principal: rtk_types::PrincipalId,
        after: u64,
        space: Option<SpaceId>,
    ) {
        let mut held = self.inner.held_answers.lock().unwrap();
        held.page = Some((principal, after));
        held.space = space;
    }

    pub fn held_answers(&self) -> usize {
        self.inner.held_answers.lock().unwrap().answers.len()
    }

    pub async fn release_answers(&self) {
        let held = std::mem::take(&mut *self.inner.held_answers.lock().unwrap());
        for (number, frame) in held.answers {
            let outbound = self.inner.state.lock().await.sessions[&number]
                .outbound
                .clone();
            outbound.send(frame).await.unwrap();
        }
    }

    /// Answer identity-journal reads with `pages` from now on.
    pub fn serve_journal_pages(&self, pages: JournalPage) {
        *self.inner.journal_pages.lock().unwrap() = pages;
    }

    /// Hold these entries of one principal's journal, and answer reads of it with them.
    pub fn keep_journal(&self, notices: Vec<rtk_sdk::IdentityNotice>) {
        self.serve_journal_pages(JournalPage::Kept);
        let entries = notices
            .into_iter()
            .map(|notice| rtk_broker::wire::IdentityLogEntry {
                receipt: notice.receipt,
                event: notice.event,
            });
        *self.inner.kept_journal.lock().unwrap() = entries.collect();
    }

    /// What it holds of that journal, as it serves it to everybody.
    pub fn journal(&self) -> Vec<rtk_broker::wire::IdentityLogEntry> {
        self.inner.kept_journal.lock().unwrap().clone()
    }

    /// Journal `event` behind what it holds. The same event again gets its first receipt.
    pub fn keep_event(
        &self,
        event: rtk_proto::AuthorityEvent,
    ) -> Option<Signed<rtk_broker::wire::IdentitySequenced>> {
        let principal = match &event {
            rtk_proto::AuthorityEvent::IdentityRecord { principal, .. } => *principal,
            rtk_proto::AuthorityEvent::ControllerSetChange(signed) => signed.statement.principal,
            _ => return None,
        };
        let digest = event.dedup_key().ok()?.0;
        let mut kept = self.inner.kept_journal.lock().unwrap();
        if let Some(held) = kept
            .iter()
            .find(|held| held.receipt.statement.event == digest)
        {
            return Some(held.receipt.clone());
        }
        let receipt = Signed::sign(
            rtk_broker::wire::IdentitySequenced {
                principal,
                position: kept.len() as u64 + 1,
                event: digest,
                sequenced_at: self.inner.clock.now(),
            },
            &self.inner.key,
        )
        .ok()?;
        kept.push(rtk_broker::wire::IdentityLogEntry {
            receipt: receipt.clone(),
            event,
        });
        Some(receipt)
    }

    /// The page of that journal behind the position `after`, with what stands behind `shown_after`.
    fn kept_after(
        &self,
        principal: rtk_types::PrincipalId,
        after: u64,
        shown_after: u64,
    ) -> Option<rtk_broker::wire::IdentityLog> {
        let entries: Vec<_> = self
            .inner
            .kept_journal
            .lock()
            .unwrap()
            .iter()
            .filter(|held| held.receipt.statement.position > shown_after)
            // As many as a broker's page has.
            .take(128)
            .cloned()
            .collect();
        let through = entries
            .last()
            .map_or(after, |last| last.receipt.statement.position);
        let progress = Signed::sign(
            rtk_broker::wire::IdentityLogProgress {
                read_at: Some(self.inner.clock.now()),
                principal,
                after,
                through,
                receipts: rtk_broker::wire::IdentityLogProgress::receipts(&entries).ok()?,
            },
            &self.inner.key,
        )
        .ok()?;
        Some(rtk_broker::wire::IdentityLog {
            progress: Some(progress),
            entries,
            through,
        })
    }

    /// Sign identity-journal receipts with `key` from now on, as a peer homing the principals
    /// would.
    pub fn sign_identity_logs_with(&self, key: SigningKey) {
        *self.inner.identity_signer.lock().unwrap() = Some(key);
    }

    /// What every search of a transparent space finds from now on, genuine or not.
    pub fn set_found(&self, posts: Vec<rtk_broker::wire::FoundPost>) {
        *self.inner.found.lock().unwrap() = posts;
    }

    /// How many searches reached it.
    pub fn searches(&self) -> u64 {
        self.inner.searches.load(Ordering::SeqCst)
    }

    /// The peers named in the directory this broker signs.
    pub fn set_peers(&self, peers: Vec<rtk_broker::wire::PeerKey>) {
        *self.inner.peers.lock().unwrap() = peers;
    }

    /// Advance decision time at the journal commit, before returning its acknowledgment.
    pub fn advance_after_next_attempt(&self, clock: super::OffClock, by: DurationMs) {
        *self.inner.after_attempt.lock().unwrap() = Some((clock, by));
    }

    fn lease(&self) -> SequencerLease {
        SequencerLease::new(Generation(1), self.inner.id)
    }

    /// The next acceptance is sequenced but its answer is lost (a cut after the send).
    pub fn drop_next_acceptance(&self) {
        self.inner
            .drop_next_acceptance
            .store(true, Ordering::SeqCst);
    }

    /// The next acceptance is sequenced and shown to its sender, and answered with a refusal.
    pub fn refuse_after_next_acceptance(&self) {
        self.inner
            .refuse_after_acceptance
            .store(true, Ordering::SeqCst);
    }

    /// Take evidence appends and never acknowledge them (a stalled or hostile journal).
    pub fn withhold_evidence_acks(&self) {
        self.inner.withhold_evidence.store(true, Ordering::SeqCst);
    }

    /// Answer each question about the authority feeds with a fresh statement that they are complete
    /// and hold no revocation and no burn, whatever ended: a broker that keeps silent on purpose.
    pub fn keep_silent_about_ends(&self) {
        self.inner.silent_feeds.store(true, Ordering::SeqCst);
    }

    /// Leave the head of the burns out of the feeds, or put it in again.
    #[allow(dead_code)]
    pub fn halve_feeds(&self, halved: bool) {
        self.inner.halved_feeds.store(halved, Ordering::SeqCst);
    }

    /// `client`'s device asks for the authority feeds of its spaces and applies the answer, by which
    /// nothing ended. Unless this broker serves its evidence journal, a hold then goes on for want of
    /// that.
    pub async fn read_feeds(&self, client: &rtk_sdk::BrokerClient, spaces: &[SpaceId]) {
        self.keep_silent_about_ends();
        for space in spaces {
            let through = self.read(*space, Seq(0), 100_000, None).await.1;
            let genesis = rtk_proto::JournalHead::genesis(Scope::Space(*space));
            let head = self.signs(rtk_retention::feed::BurnFeedHead {
                space: *space,
                journal: rtk_proto::FeedHead {
                    position: genesis.position,
                    hash: genesis.hash.0,
                },
                through,
                at: self.inner.clock.now(),
            });
            let query = rtk_broker::burn_feed::Query {
                witnessed: None,
                space: *space,
                after: 0,
                nonce: [0; 32],
            };
            let entries = Vec::new();
            let page = rtk_broker::burn_feed::Page {
                query,
                entries,
                head,
            };
            self.burn_sync_page(*space, Ok(page));
        }
        if let Err(error) = client.refresh_use_authority().await {
            assert_eq!(error.outcome(), Outcome::JournalUnavailable);
        }
    }

    /// Date what `device` is told of the feeds by `clock`, its own wrong one, so that it notices
    /// nothing.
    pub fn flatter(&self, device: DeviceId, clock: rtk_env::ManualClock) {
        self.inner.flattered.lock().unwrap().insert(device, clock);
    }

    async fn silent_feeds(
        &self,
        query: &rtk_broker::endpoint_feeds::FeedQuery,
    ) -> Signed<rtk_broker::endpoint_feeds::FeedSnapshot> {
        let mut logs = Vec::new();
        for space in &query.spaces {
            logs.push((*space, self.read(*space, Seq(0), 100_000, None).await.1));
        }
        let head = rtk_proto::FeedHead {
            position: 1,
            hash: [1; 32],
        };
        let now = {
            let flattered = self.inner.flattered.lock().unwrap();
            let clock = flattered.get(&query.device);
            clock.map_or_else(|| self.inner.clock.now(), |clock| clock.now())
        };
        let head = Some((head, now));
        let feeds = self.signs(rtk_broker::endpoint_feeds::AuthorityFeeds {
            revocation_head: head,
            revoked_tokens: Vec::new(),
            burn_head: head.filter(|_| !self.inner.halved_feeds.load(Ordering::SeqCst)),
            tombstones: Vec::new(),
            kt_head: None,
            kt_at: None,
        });
        self.signs(rtk_broker::endpoint_feeds::FeedSnapshot {
            custody: None,
            home: None,
            nonce: query.nonce,
            device: query.device,
            spaces: query.spaces.clone(),
            after: query.cursors.clone(),
            cursors: Vec::new(),
            feeds: Some(feeds),
            revoked_secrets: Vec::new(),
            burns: Vec::new(),
            logs,
        })
    }

    /// Sequence results and renewals without checking the claim they name: a faulty or hostile
    /// broker, so only the endpoints' own checks stand between a forged result and a request.
    pub fn stop_fencing_results(&self) {
        self.inner.unfenced_results.store(true, Ordering::SeqCst);
    }

    /// Messages sequenced so far.
    pub fn accepted(&self) -> u64 {
        self.inner.accepted.load(Ordering::SeqCst)
    }

    /// Pass each receipt on to the device that sent its message from now on (§9.2).
    pub fn forward_receipts(&self) {
        self.inner.forward_receipts.store(true, Ordering::SeqCst);
    }

    /// Hand `receipts` to the connected `device`, whoever may have reported them.
    pub async fn hand_receipts(&self, device: DeviceId, receipts: Vec<Signed<rtk_proto::Receipt>>) {
        let frame = Frame::wrap(0, &Receipts { receipts }).unwrap();
        let state = self.inner.state.lock().await;
        let handle = state.sessions.values().find(|held| held.device == device);
        handle.unwrap().outbound.try_send(frame).unwrap();
    }

    pub fn replication_lag(&self, lag: bool) {
        self.inner.replication_lag.store(lag, Ordering::SeqCst);
    }

    pub fn session_counter(&self) -> u64 {
        self.inner.next_session.load(Ordering::SeqCst)
    }

    /// Receipts endpoints reported.
    pub fn receipts(&self) -> u64 {
        self.inner.receipts.load(Ordering::SeqCst)
    }

    /// Refuse before acceptance, optionally withholding the replies until the client closes.
    /// Refuse the next `count` messages and space creations as a broker without the sequencer
    /// lease does.
    pub fn fence_next(&self, count: u64) {
        self.inner.fence_next.store(count, Ordering::SeqCst);
    }

    pub fn remaining_quorum_answers(&self) -> usize {
        self.inner.quorum_answers.lock().unwrap().len()
    }

    pub fn answer_quorums(
        &self,
        answers: impl IntoIterator<Item = Result<rtk_broker::quorum::QuorumDecision, Outcome>>,
    ) {
        *self.inner.quorum_answers.lock().unwrap() = answers.into_iter().collect();
    }

    pub fn async_only(&self) {
        self.inner.async_only.store(true, Ordering::SeqCst);
    }

    pub fn offer_joins(&self) {
        self.inner.offers_joins.store(true, Ordering::SeqCst);
    }

    pub fn join_wakes(&self, count: u64) {
        self.inner.joined_wakes.store(count, Ordering::SeqCst);
    }

    pub fn grant_no_wake(&self, count: u64) {
        self.inner.ungranted_wakes.store(count, Ordering::SeqCst);
    }

    /// Answer requests for `operation` with `answer` from now on.
    pub fn answer(&self, operation: &'static str, answer: Answer) {
        self.inner.answers.lock().unwrap().insert(operation, answer);
    }

    pub fn overload_sends(&self, count: u64, hold: bool) {
        *self.inner.trouble.lock().unwrap() = None;
        self.inner.overload_sends.store(count, Ordering::SeqCst);
        self.inner.hold_overloads.store(hold, Ordering::SeqCst);
    }

    pub fn overload_for(&self, count: u64, wait: DurationMs) {
        self.overload_sends(count, false);
        *self.inner.retry_after.lock().unwrap() = Some(wait);
    }

    /// Answer the next `count` sends with `outcome`, and store none of them.
    pub fn refuse_sends(&self, count: u64, outcome: Outcome) {
        self.overload_sends(count, false);
        *self.inner.trouble.lock().unwrap() = Some(outcome);
    }

    /// Refuse every commit that says it removes one of `devices`, as the broker does where its
    /// sender has no right to and they did not ask for it, until told otherwise.
    pub fn keep(&self, devices: &[DeviceId]) {
        *self.inner.kept.lock().unwrap() = devices.iter().copied().collect();
    }

    pub fn refused_removals(&self) -> u64 {
        self.inner.refused_removals.load(Ordering::SeqCst)
    }

    pub fn send_attempts(&self) -> u64 {
        self.inner.send_attempts.load(Ordering::SeqCst)
    }

    pub fn unknown_next_acceptance(&self) {
        self.inner
            .unknown_next_acceptance
            .store(true, Ordering::SeqCst);
    }

    pub async fn restore_gate(&self, decision: &rtk_store::RestoreDecision)
    where
        P: rtk_store::RestoreStore,
    {
        self.inner
            .primary
            .set_restore_decision(decision)
            .await
            .unwrap();
    }

    pub async fn evidence_entries(&self, space: SpaceId) -> Vec<rtk_proto::JournalEntry> {
        self.inner
            .journal
            .read_from(Scope::Space(space), 1, 128)
            .await
            .unwrap()
    }

    /// Spaces explicitly read by this device since the last observation, excluding live delivery.
    pub async fn take_cursor_reads(&self, device: DeviceId) -> BTreeSet<SpaceId> {
        let mut state = self.inner.state.lock().await;
        state
            .sessions
            .values_mut()
            .filter(|handle| handle.device == device)
            .flat_map(|handle| std::mem::take(&mut handle.cursor_reads))
            .collect()
    }

    /// Leave cursor requests for this space unanswered while serving the rest of the session.
    pub fn silence_reads(&self, space: SpaceId) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .silent_reads = true;
    }

    /// Refuse the next `count` cursor reads of `space`, as while its sequencer is away.
    pub fn refuse_reads(&self, space: SpaceId, count: u64) {
        self.inner.unreadable.lock().unwrap().insert(space, count);
    }

    /// Overload the first nonempty resume and observe it and the individual retries.
    pub fn overload_resume(
        &self,
        delay: DurationMs,
    ) -> mpsc::Receiver<(std::time::Instant, SessionResume)> {
        let (probe, rx) = OverloadProbe::new(delay);
        *self.inner.resume_probe.lock().unwrap() = Some(probe);
        rx
    }

    /// Refuse the first frame reporting this message, and timestamp each attempt.
    pub fn overload_report(
        &self,
        device: DeviceId,
        message: MessageRef,
        delay: DurationMs,
    ) -> mpsc::Receiver<(std::time::Instant, ())> {
        let (probe, rx) = OverloadProbe::new(delay);
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(message.space)
            .or_default()
            .report_probe = Some((device, message.seq, probe));
        rx
    }

    /// Overload one space's first cursor read and observe its retries.
    pub fn overload_read(
        &self,
        space: SpaceId,
        delay: DurationMs,
    ) -> mpsc::Receiver<(std::time::Instant, rtk_proto::CursorRead)> {
        let (probe, rx) = OverloadProbe::new(delay);
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .read_probe = Some(probe);
        rx
    }

    /// Refuse the next `count` resumes that name `space`, as a busy one does. Its reads are answered.
    pub fn refuse_resumes(&self, space: SpaceId, count: u64) {
        self.inner.busy.lock().unwrap().insert(space, count);
    }

    /// Refuse the first two denials of this message independently of receipt traffic.
    pub fn refuse_two_denials(&self, message: MessageRef) {
        self.inner
            .denial_refusals
            .lock()
            .unwrap()
            .insert(message, 0);
    }

    pub fn denials_refused(&self, message: MessageRef) -> u64 {
        self.inner.denial_refusals.lock().unwrap()[&message]
    }

    /// Refuse the next `count` frames of receipts or denials that name `space` with `outcome`.
    pub fn refuse_reports(&self, space: SpaceId, count: u64, outcome: Outcome) {
        let mut unreported = self.inner.unreported.lock().unwrap();
        unreported.insert(space, (count, outcome));
    }

    /// How many more reports about `space` are to be refused.
    pub fn reports_to_refuse(&self, space: SpaceId) -> u64 {
        let unreported = self.inner.unreported.lock().unwrap();
        unreported.get(&space).map_or(0, |(count, _)| *count)
    }

    /// Whether a receipt for the message at `seq` of `space` was taken.
    pub fn reported(&self, space: SpaceId, seq: Seq) -> bool {
        let reported = self.inner.reported.lock().unwrap();
        reported.contains(&(space, seq))
    }

    /// The refusal of a report about `spaces`, if one of them is to be refused.
    fn report_refused(&self, spaces: impl IntoIterator<Item = SpaceId>) -> Option<Outcome> {
        let mut unreported = self.inner.unreported.lock().unwrap();
        let refusal = spaces
            .into_iter()
            .find(|space| unreported.get(space).is_some_and(|(count, _)| *count > 0))?;
        let (count, outcome) = unreported.get_mut(&refusal)?;
        *count -= 1;
        Some(outcome.clone())
    }

    /// Close every live session (the clients reconnect and resume).
    pub fn cut(&self) {
        let mut tasks = self.inner.tasks.lock().unwrap();
        tasks.abort_all();
    }

    /// Serve one session on `transport`.
    pub fn serve<T: FrameTransport + 'static>(&self, transport: T, exporter: Option<[u8; 32]>) {
        self.serve_route(transport, exporter, None);
    }

    fn serve_route<T: FrameTransport + 'static>(
        &self,
        transport: T,
        exporter: Option<[u8; 32]>,
        except: Option<SpaceId>,
    ) {
        let broker = self.clone();
        let mut tasks = self.inner.tasks.lock().unwrap();
        tasks.spawn(async move {
            let _ = broker.session(transport, exporter, except).await;
        });
    }

    /// A connector over in-memory transports.
    pub fn connector(&self) -> MemoryConnector<P, J> {
        MemoryConnector {
            except: None,
            broker: self.clone(),
        }
    }

    pub fn omit_resume(&self, space: SpaceId) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .omit_resume = true;
    }

    pub fn resumes(&self, space: SpaceId) -> usize {
        self.inner
            .told
            .lock()
            .unwrap()
            .get(&space)
            .map_or(0, |t| t.resumes)
    }

    pub fn omit_report(&self, space: SpaceId, seq: Seq) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .omit_report = Some(seq);
    }

    pub fn report_omitted(&self, space: SpaceId) -> bool {
        self.inner
            .told
            .lock()
            .unwrap()
            .get(&space)
            .is_some_and(|t| t.omit_report.is_none())
    }

    pub fn overload_kept(
        &self,
        space: SpaceId,
        delay: DurationMs,
    ) -> mpsc::Receiver<(std::time::Instant, u64)> {
        let (probe, rx) = OverloadProbe::new(delay);
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .kept_probe = Some(probe);
        rx
    }

    pub fn silence_kept(&self, space: SpaceId) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .silent_kept = true;
    }

    pub fn lose_reports(&self, space: SpaceId, through: u64) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .lost_through = Some(through);
    }

    pub fn keep_denial(&self, denial: Denial) {
        let space = denial.message.space;
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .kept_denials
            .push(denial);
    }

    pub fn kept_reads(&self, space: SpaceId) -> Vec<u64> {
        self.inner
            .told
            .lock()
            .unwrap()
            .get(&space)
            .map(|t| t.kept_reads.clone())
            .unwrap_or_default()
    }

    pub fn omit_next_read(&self, space: SpaceId) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .omit_next_read = true;
    }

    pub fn readers(&self, space: SpaceId) -> usize {
        self.inner
            .told
            .lock()
            .unwrap()
            .get(&space)
            .map_or(0, |t| t.readers.len())
    }

    // Former members can read through their removal, never beyond it.
    pub fn departed_at(&self, space: SpaceId, device: DeviceId, until: Seq) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .departed = Some((device, until));
    }

    pub fn append_after_page(&self, space: SpaceId, notice: Notice) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .after_page = Some(notice);
    }

    /// Answer one page, then send another reader’s end before the next page.
    pub fn unrelated_end(&self, space: SpaceId) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .unrelated_end = true;
    }

    /// Answer reads of `space` as if its record ended at `end`, or with all of it again.
    pub fn end_record(&self, space: SpaceId, end: Option<Seq>) {
        self.inner
            .told
            .lock()
            .unwrap()
            .entry(space)
            .or_default()
            .end = end;
    }

    /// Send `notice` for a position of `space` from now on, whatever was sequenced there, or
    /// nothing.
    pub fn tell_instead(&self, space: SpaceId, seq: Seq, notice: Option<NoticeDeliver>) {
        let mut told = self.inner.told.lock().unwrap();
        told.entry(space).or_default().instead.insert(seq, notice);
    }

    /// Send the message at a position of `space` as its header alone from now on.
    pub fn send_bare(&self, space: SpaceId, seq: Seq) {
        let mut told = self.inner.told.lock().unwrap();
        told.entry(space).or_default().bare.insert(seq);
    }

    /// `notice` as this broker signs it for a position of `space`.
    pub fn notice_at(
        &self,
        space: SpaceId,
        seq: Seq,
        notice: Notice,
        proof: Option<(Signed<rtk_proto::Tombstone>, rtk_proto::SignedAnnotation)>,
    ) -> NoticeDeliver {
        NoticeDeliver::new(
            self.annotated(space, seq, notice.digest().unwrap()),
            notice,
            proof.map(Box::new),
        )
    }

    /// A statement in this broker's name.
    pub fn signs<T: rtk_proto::Statement>(&self, statement: T) -> Signed<T> {
        Signed::sign(statement, &self.inner.key).unwrap()
    }

    /// This broker's annotation of an item with `header_digest` at a position of `space`.
    pub fn annotated(
        &self,
        space: SpaceId,
        seq: Seq,
        header_digest: rtk_types::HeaderDigest,
    ) -> rtk_proto::SignedAnnotation {
        Signed::sign(
            DeliveryAnnotation {
                wake_window: None,
                readmitted: None,
                proven_parent: None,
                request_hop_limit: None,
                claim_exhausted: false,
                space,
                seq,
                generation: Generation(1),
                delivered_at: self.inner.clock.now(),
                wake_granted: WakeLevel::None,
                header_digest,
                epoch: 0,
                franking_tag: rtk_crypto::FrankingTag([0; 32]),
            },
            &self.inner.key,
        )
        .unwrap()
    }

    /// Sequence a notice of this broker's own in `space`, after what is there.
    pub async fn sequence_notice(
        &self,
        space: SpaceId,
        notice: Notice,
        proof: Option<(Signed<rtk_proto::Tombstone>, rtk_proto::SignedAnnotation)>,
    ) -> Seq {
        let digest = notice.digest().unwrap();
        let at = |seq| self.notice_at(space, seq, notice, proof);
        self.sequence_own(space, digest, at).await
    }

    /// Sequence `header` in `space` as if a member had sent it, with none of the checks an honest
    /// broker makes: who signed it, and whether its request ID is taken.
    pub async fn sequence_header(&self, space: SpaceId, header: rtk_proto::SignedHeader) -> Seq {
        let digest = header.digest().unwrap();
        let at = |seq| Deliver {
            annotation: self.annotated(space, seq, digest),
            header,
            mls: Vec::new(),
        };
        self.sequence_own(space, digest, at).await
    }

    async fn sequence_own<T: rtk_proto::FrameBody>(
        &self,
        space: SpaceId,
        digest: rtk_types::HeaderDigest,
        at: impl FnOnce(Seq) -> T,
    ) -> Seq {
        let mut state = self.inner.state.lock().await;
        self.ensure_space(&mut state, space).await.unwrap();
        let log = state.spaces.get_mut(&space).unwrap();
        let now = self.inner.clock.now();
        let request = SendRequest {
            sender_device: log.sequencer.holder(),
            space,
            request: RequestId::from_bytes(digest.as_bytes()[..16].try_into().unwrap()),
            idempotency_key: rtk_proto::IdempotencyKey(digest.as_bytes()[..16].try_into().unwrap()),
            generation: log.sequencer.generation(),
            holder: log.sequencer.holder(),
            header_digest: digest,
        };
        let decision = log.sequencer.accept(now, request.clone()).unwrap();
        let SequencerDecision::Accepted(acceptance) = &decision else {
            panic!("a new item");
        };
        let seq = acceptance.seq;
        log.last_at = log.last_at.max(now);
        let delivered = at(seq);
        let primary = &self.inner.primary;
        let mut txn = primary.sequenced(space, self.lease()).await.unwrap();
        let dedup = DedupKey(rtk_crypto::sha256(
            &rtk_codec::to_vec(&request.key()).unwrap(),
        ));
        let bytes = rtk_codec::to_vec(&delivered).unwrap();
        assert_eq!(
            txn.append_ciphertext(dedup, bytes).await.unwrap().seq,
            seq,
            "store and sequencer agree on the sequence"
        );
        txn.commit().await.unwrap();
        log.sequencer.commit(request, &decision).unwrap();
        for handle in state.sessions.values() {
            if handle.spaces.contains(&space) {
                let _ = handle
                    .outbound
                    .try_send(Frame::wrap(0, &delivered).unwrap());
            }
        }
        seq
    }

    /// At most `max` items of `space` after `after` as `principal` reads them, and where the
    /// broker says that its record ends.
    async fn read(
        &self,
        space: SpaceId,
        after: Seq,
        max: usize,
        principal: Option<rtk_types::PrincipalId>,
    ) -> (Vec<Frame>, Seq) {
        let primary = &self.inner.primary;
        let items = primary.read_space_from(space, Seq(after.0 + 1), max).await;
        let items = items.unwrap_or_default();
        let all = primary.read_space_from(space, Seq(1), 100_000).await;
        let all = all.unwrap_or_default();
        let told = self.inner.told.lock().unwrap();
        let told = told.get(&space);
        let end = told.and_then(|told| told.end);
        let head = all.last().map_or(Seq(0), |item| item.seq);
        let head = end.map_or(head, |end| end.min(head));
        let through = match items.last() {
            // As the product's broker: at the end of the log, where the space stands.
            Some(last) if items.len() >= max => last.seq.min(head),
            _ => head,
        };
        let mut frames = Vec::new();
        for item in items.iter().filter(|item| item.seq <= head) {
            match told.and_then(|told| told.instead.get(&item.seq)) {
                Some(None) => {}
                Some(Some(notice)) => frames.push(Frame::wrap(0, notice).unwrap()),
                None => {
                    if let Ok(notice) = rtk_codec::from_slice::<NoticeDeliver>(&item.ciphertext) {
                        frames.push(Frame::wrap(0, &notice).unwrap());
                        continue;
                    }
                    let mut deliver: Deliver = rtk_codec::from_slice(&item.ciphertext).unwrap();
                    if told.is_some_and(|told| told.bare.contains(&item.seq)) {
                        deliver.mls.clear();
                    }
                    let frame = match principal {
                        Some(to) => delivery_frame(
                            &deliver,
                            to,
                            told.is_some_and(|told| told.joined.contains(&item.seq)),
                            &self.inner.key,
                        ),
                        None => Frame::wrap(0, &deliver).unwrap(),
                    };
                    frames.push(frame);
                }
            }
        }
        (frames, through)
    }

    /// When `message` burns at the latest, by its header and the server's date.
    pub async fn ends(&self, message: MessageRef) -> Option<rtk_types::Timestamp> {
        let log = self.log(message.space).await;
        let item = log
            .iter()
            .find(|item| item.annotation.statement.message_ref() == message);
        let item = item.unwrap();
        let sent = item.annotation.statement.delivered_at;
        let triggers = &item.header.statement.burn_class.triggers;
        let ends = triggers.triggers().iter().map(|trigger| match trigger {
            rtk_types::BurnTrigger::AtTime { at } => *at,
            rtk_types::BurnTrigger::AfterDuration { after } => sent.saturating_add(*after),
            other => panic!("{other:?}"),
        });
        ends.min()
    }

    /// The messages and commits sequenced in a space, in order.
    pub async fn send_audit(&self, message: rtk_types::MessageRef) -> Option<rtk_proto::SendAudit> {
        self.inner
            .state
            .lock()
            .await
            .send_audit
            .get(&message.header_digest)
            .copied()
    }

    pub async fn log(&self, space: SpaceId) -> Vec<Deliver> {
        self.inner
            .primary
            .read_space_from(space, Seq(1), 100_000)
            .await
            .unwrap()
            .into_iter()
            .filter(|item| rtk_codec::from_slice::<NoticeDeliver>(&item.ciphertext).is_err())
            .map(|item| rtk_codec::from_slice(&item.ciphertext).unwrap())
            .collect()
    }

    /// Serve the actual journal, page by page, followed by its challenge-bound completeness
    /// statement. The same helper exercises SQLite and PostgreSQL journal implementations.
    pub async fn replay_evidence(&self, endpoint: &rtk_sdk::Endpoint, space: SpaceId) {
        let nonce = endpoint.begin_evidence_replay(space).await.unwrap();
        let head = self.inner.journal.head(Scope::Space(space)).await.unwrap();
        let mut position = 1;
        while position <= head.position {
            let entries = self
                .inner
                .journal
                .read_from(Scope::Space(space), position, 128)
                .await
                .unwrap();
            assert!(!entries.is_empty());
            position = entries.last().unwrap().position() + 1;
            endpoint.replay_evidence(space, entries).await.unwrap();
        }
        let claims = self.claim_generations(space).await;
        let proof = Signed::sign(
            rtk_sdk::EvidenceHead {
                gaps: Default::default(),
                space,
                nonce,
                head,
                at: self.inner.clock.now(),
                claims,
            },
            &self.inner.key,
        )
        .unwrap();
        endpoint.finish_evidence_replay(proof, None).await.unwrap();
    }

    /// Serialize the principal's read counter in the actual primary backend before returning
    /// the grant. A lost grant consumes an attempt; no other device can reuse its ordinal.
    pub async fn read_claim(
        &self,
        request: rtk_sdk::ReadClaimRequest,
    ) -> rtk_sdk::Result<Signed<rtk_sdk::ReadClaimGrant>> {
        let Issuer::Device(device) = request.receipt.statement.issuer() else {
            return Err(Outcome::PolicyDenied.into());
        };
        let ReceiptSubject::Message(message) = *request.receipt.statement.subject() else {
            return Err(Outcome::PolicyDenied.into());
        };
        let key = *self
            .inner
            .keys
            .lock()
            .unwrap()
            .get(&device)
            .ok_or(Outcome::NotAdmitted)?;
        request.receipt.verify(&key)?;
        let principal = self
            .inner
            .state
            .lock()
            .await
            .sessions
            .values()
            .find(|s| s.device == device)
            .map(|s| s.principal)
            .ok_or(Outcome::NotAdmitted)?;
        if principal != request.principal {
            return Err(Outcome::PolicyDenied.into());
        }
        let items = self
            .inner
            .primary
            .read_space_from(message.space, message.seq, 1)
            .await?;
        let deliver: Deliver =
            rtk_codec::from_slice(&items.first().ok_or(Outcome::NotFound)?.ciphertext)?;
        if deliver.annotation.statement.message_ref() != message {
            return Err(Outcome::TargetMismatch.into());
        }
        let id = DedupKey(rtk_crypto::sha256(&rtk_codec::to_vec(&(
            "read-claim",
            message,
            principal,
        ))?));
        let mut tx = self
            .inner
            .primary
            .sequenced(message.space, self.lease())
            .await?;
        let mut claims: rtk_retention::copy::ReadClaims =
            match tx.get(rtk_store::StateTable::Receipts, id).await? {
                Some(bytes) => rtk_codec::from_slice(&bytes)?,
                None => rtk_retention::copy::ReadClaims::new(
                    message,
                    principal,
                    &deliver.header.statement.burn_class,
                )?,
            };
        claims.recover_unconfirmed(); // consumed ordinals stay consumed even if the device vanished
        claims.claim(device)?;
        let prior = claims.clone();
        let roster = [(
            device,
            rtk_retention::integrity::DeviceAuthority { principal, key },
        )]
        .into_iter()
        .collect();
        claims.record_attempt(&request.receipt, &roster)?;
        tx.put(
            rtk_store::StateTable::Receipts,
            id,
            rtk_codec::to_vec(&claims)?,
        )
        .await?;
        tx.commit().await?;
        Ok(Signed::sign(
            rtk_sdk::ReadClaimGrant {
                prior,
                receipt: request.receipt,
            },
            &self.inner.key,
        )?)
    }

    /// Sequence a raw send as if a session of `device` had submitted it (a hostile or
    /// non-SDK sender). Returns the broker's answer.
    pub async fn sequence_raw(&self, device: DeviceId, send: SendMessage) -> Frame {
        self.sequence(None, device, 0, send, None).await
    }

    async fn ensure_space(&self, state: &mut State, space: SpaceId) -> Result<(), StoreError> {
        if state.spaces.contains_key(&space) {
            return Ok(());
        }
        let primary = &self.inner.primary;
        primary.ensure_space(space).await?;
        primary
            .advance_generation(space, Generation(1), self.inner.id)
            .await?;
        self.inner
            .journal
            .advance_generation(Scope::Space(space), Generation(1), self.inner.id)
            .await?;
        let holder = DeviceId::from_bytes(self.inner.id.as_bytes()[..16].try_into().unwrap());
        // Nothing takes what is scheduled off this broker's queue again, so it has no limit.
        let config = SequencerConfig {
            queue_limit: usize::MAX,
            ..Default::default()
        };
        let mut sequencer = Sequencer::new(space, Generation(1), holder, config);
        sequencer.set_quorum(QuorumStatus::Established);
        state.spaces.insert(
            space,
            SpaceLog {
                sequencer,
                epoch: 0,
                senders: BTreeMap::new(),
                effects: BTreeMap::new(),
                claims: BTreeMap::new(),
                willing: BTreeMap::new(),
                last_at: rtk_types::Timestamp::from_millis(0),
                wake_starts: BTreeMap::new(),
            },
        );
        Ok(())
    }

    async fn session<T: FrameTransport>(
        &self,
        mut transport: T,
        exporter: Option<[u8; 32]>,
        except: Option<SpaceId>,
    ) -> Result<(), TransportError> {
        // Proof-of-possession handshake (§4.9).
        let hello: ClientHello = transport.recv().await?.open()?;
        let session_id = SessionId::from_bytes(rand_bytes(
            self.inner.next_session.fetch_add(1, Ordering::SeqCst),
        ));
        let offer = CapabilityOffer::local(
            rtk_proto::mandatory().map(|d| d.capability_id()).chain(
                [
                    "space.direct",
                    "locator",
                    "register",
                    "store.e1",
                    rtk_types::capabilities::FILE_USE,
                ]
                .into_iter()
                .filter(|id| *id != "store.e1" || !self.inner.async_only.load(Ordering::SeqCst))
                .chain(
                    self.inner
                        .offers_joins
                        .load(Ordering::SeqCst)
                        .then_some(rtk_types::capabilities::WAKE_JOIN),
                )
                .filter_map(|id| id.parse().ok()),
            ),
        )
        .map_err(TransportError::Frame)?;
        let selection =
            rtk_proto::negotiate(&offer, &hello.offer).map_err(TransportError::Frame)?;
        let challenge = Signed::sign(
            BrokerChallenge {
                broker: self.inner.id,
                session: session_id,
                hello: hello.digest().map_err(TransportError::Frame)?,
                nonce: rand_bytes(7).repeat(2).try_into().unwrap(),
                offer,
                selection,
                issued_at: self.inner.clock.now(),
                key_changes: Vec::new(),
            },
            &self.inner.key,
        )
        .map_err(TransportError::Frame)?;
        transport.send(Frame::wrap(0, &challenge)?).await?;
        let prove: SessionProve = transport.recv().await?.open()?;
        let device_key = prove.certificate.statement.device_key;
        let refused = |outcome| Frame::wrap(0, &Refused { outcome });
        let proof = match prove.proof.verify(&device_key) {
            Ok(proof) => proof.clone(),
            Err(_) => {
                transport.send(refused(Outcome::SignatureInvalid)?).await?;
                return Ok(());
            }
        };
        if proof.check(&hello, &challenge, exporter).is_err()
            || prove.certificate.statement.device != hello.device
        {
            transport.send(refused(Outcome::SignatureInvalid)?).await?;
            return Ok(());
        }
        let device = hello.device;
        let principal = prove.certificate.statement.principal;
        self.register_device(device, device_key);
        transport
            .send(Frame::wrap(
                0,
                &SessionReady {
                    session: session_id,
                    expires: proof.expires,
                    probationary: false,
                },
            )?)
            .await?;
        let number = self.inner.next_session.fetch_add(1, Ordering::SeqCst);
        let (outbound, mut queue) = mpsc::channel(SESSION_QUEUE);
        self.inner.state.lock().await.sessions.insert(
            number,
            SessionHandle {
                cursor_reads: BTreeSet::new(),
                selected_e1: challenge
                    .statement
                    .selection
                    .ids
                    .iter()
                    .any(|id| id.as_str() == "store.e1"),
                device,
                principal,
                outbound,
                spaces: BTreeSet::new(),
            },
        );
        let mut last_batch = 0u64;
        let result = loop {
            tokio::select! {
                frame = transport.recv() => {
                    let frame = match frame {
                        Ok(frame) => frame,
                        Err(error) => break Err(error),
                    };
                    if !SessionBatch::is(&frame) {
                        // Every frame after the handshake travels in a session-signed batch.
                        let _ = transport.send(refused(Outcome::SignatureInvalid)?).await;
                        break Ok(());
                    }
                    let batch = SessionBatch::open(&frame).map_err(|_| TransportError::Closed)?;
                    let Ok(statement) = batch.verify(&proof.session_key) else {
                        let _ = transport.send(refused(Outcome::SignatureInvalid)?).await;
                        break Ok(());
                    };
                    if statement.session != session_id || statement.batch <= last_batch {
                        let _ = transport.send(refused(Outcome::SignatureInvalid)?).await;
                        break Ok(());
                    }
                    last_batch = statement.batch;
                    let FrameBatch { frames, .. } = statement.clone();
                    let mut end = false;
                    for inner in frames {
                        if let Some(reply) = self.handle(number, device, inner, &mut end, except).await {
                            for frame in reply {
                                transport.send(frame).await?;
                            }
                        }
                    }
                    if end {
                        break Ok(());
                    }
                }
                Some(frame) = queue.recv() => {
                    transport.send(frame).await?;
                }
            }
        };
        self.inner.state.lock().await.sessions.remove(&number);
        result
    }

    async fn handle(
        &self,
        session: u64,
        device: DeviceId,
        frame: Frame,
        end: &mut bool,
        except: Option<SpaceId>,
    ) -> Option<Vec<Frame>> {
        if let Some(answer) = self.inner.answers.lock().unwrap().get(frame.op.as_str()) {
            let key = *self.inner.keys.lock().unwrap().get(&device)?;
            return Some(vec![match answer(device, key, &frame) {
                Ok(body) if frame.is::<rtk_broker::wire::OrgRootRead>() => {
                    let reply: rtk_broker::wire::OrgRoots = rtk_codec::from_slice(&body).ok()?;
                    Frame::wrap(frame.corr, &reply).ok()?
                }
                Ok(body) if frame.is::<rtk_broker::wire::OwnPings>() => Frame {
                    body,
                    op: rtk_broker::wire::ops::OWN_PINGS_RESULT.into(),
                    ..frame
                },
                Ok(body) if frame.is::<rtk_broker::wire::IdentityMembership>() => {
                    let reply: rtk_broker::wire::IdentityMembershipAccepted =
                        rtk_codec::from_slice(&body).ok()?;
                    Frame::wrap(frame.corr, &reply).ok()?
                }
                Ok(body) if frame.is::<rtk_broker::wire::CheckProjection>() => Frame::wrap(
                    frame.corr,
                    &rtk_codec::from_slice::<rtk_broker::wire::ProjectionStatus>(&body).ok()?,
                )
                .ok()?,
                Ok(body) => Frame { body, ..frame },
                Err(outcome) => Frame::wrap(frame.corr, &Refused { outcome }).ok()?,
            }]);
        }
        if frame.op == rtk_broker::burn_feed::CLOSED {
            // Of a space whose feed is refused as lost: a journal without any decision.
            let query: Signed<rtk_broker::burn_feed::Query> =
                rtk_codec::from_slice(&frame.body).ok()?;
            let key = *self.inner.keys.lock().unwrap().get(&device)?;
            let query = query.verify(&key).ok()?.clone();
            let genesis = rtk_proto::JournalHead::genesis(Scope::Space(query.space));
            let head = self.signs(rtk_retention::feed::ClosedFeedHead {
                space: query.space,
                journal: rtk_proto::FeedHead {
                    position: genesis.position,
                    hash: genesis.hash.0,
                },
                at: self.inner.clock.now(),
            });
            let page = self.signs(rtk_broker::burn_feed::ClosedPage {
                query,
                evidence: Vec::new(),
                entries: Vec::new(),
                head,
            });
            return Some(vec![Frame {
                body: rtk_codec::to_vec(&page).ok()?,
                ..frame
            }]);
        }
        if frame.op == rtk_broker::report_tag::CHECK {
            let signed: Signed<rtk_broker::report_tag::Query> =
                rtk_codec::from_slice(&frame.body).ok()?;
            let key = *self.inner.keys.lock().unwrap().get(&device)?;
            let checked = signed
                .verify(&key)
                .ok()?
                .check(&self.inner.key.verifying_key(), &self.inner.franking)
                .ok()?;
            let reply = Signed::sign(checked, &self.inner.key).ok()?;
            return Some(vec![Frame {
                body: rtk_codec::to_vec(&reply).ok()?,
                ..frame
            }]);
        }
        if frame.op == "burn.sync" {
            let query: Signed<rtk_broker::burn_feed::Query> =
                rtk_codec::from_slice(&frame.body).ok()?;
            let key = *self.inner.keys.lock().unwrap().get(&device)?;
            let query = query.verify(&key).ok()?.clone();
            let mut pages = self.inner.burn_pages.lock().unwrap();
            let configured = pages.get_mut(&query.space)?;
            return Some(vec![match configured {
                Err(outcome) => Frame::wrap(
                    frame.corr,
                    &Refused {
                        outcome: outcome.clone(),
                    },
                )
                .ok()?,
                Ok(page) => {
                    page.query = query.clone();
                    let mut response = page.clone();
                    response
                        .entries
                        .retain(|entry| entry.statement.head.position > query.after);
                    Frame {
                        body: rtk_codec::to_vec(&Signed::sign(response, &self.inner.key).ok()?)
                            .ok()?,
                        ..frame
                    }
                }
            }]);
        }
        if frame.is::<rtk_broker::wire::SpaceSearch>() {
            self.inner.searches.fetch_add(1, Ordering::SeqCst);
            let results = rtk_broker::wire::SpaceSearchResults {
                posts: self.inner.found.lock().unwrap().clone(),
                continue_before: None,
            };
            return Some(vec![Frame::wrap(frame.corr, &results).ok()?]);
        }
        if frame.op == "endpoint.feeds" && self.inner.silent_feeds.load(Ordering::SeqCst) {
            let key = *self.inner.keys.lock().unwrap().get(&device)?;
            let query: Signed<rtk_broker::endpoint_feeds::FeedQuery> =
                rtk_codec::from_slice(&frame.body).ok()?;
            let answer = self.silent_feeds(query.verify(&key).ok()?).await;
            return Some(vec![Frame {
                body: rtk_codec::to_vec(&answer).ok()?,
                ..frame
            }]);
        }
        if frame.op == "endpoint.evidence"
            || frame.op == rtk_broker::endpoint_evidence::EVIDENCE_GAP
        {
            let key = *self.inner.keys.lock().unwrap().get(&device)?;
            if !self.inner.serve_evidence.load(Ordering::SeqCst) {
                let refused = Refused {
                    outcome: Outcome::JournalUnavailable,
                };
                return Some(vec![Frame::wrap(frame.corr, &refused).ok()?]);
            }
            let body = if frame.op == "endpoint.evidence" {
                let query: Signed<rtk_broker::endpoint_evidence::SyncRequest> =
                    rtk_codec::from_slice(&frame.body).ok()?;
                rtk_codec::to_vec(&self.evidence_page(query.verify(&key).ok()?).await)
            } else {
                let query: Signed<rtk_broker::endpoint_evidence::GapRequest> =
                    rtk_codec::from_slice(&frame.body).ok()?;
                let request = query.verify(&key).ok()?.request;
                rtk_codec::to_vec(&self.inner.gaps.lock().unwrap().contains(&request))
            };
            return Some(vec![Frame {
                body: body.ok()?,
                ..frame
            }]);
        }
        if frame.is::<rtk_proto::CursorRead>() {
            let read: rtk_proto::CursorRead = frame.open().ok()?;
            if except == Some(read.space) {
                return Some(vec![
                    Frame::wrap(
                        frame.corr,
                        &Refused {
                            outcome: Outcome::TargetUnavailable,
                        },
                    )
                    .ok()?,
                ]);
            }
            let (principal, selected_e1) = {
                let mut state = self.inner.state.lock().await;
                let handle = state.sessions.get_mut(&session)?;
                handle.cursor_reads.insert(read.space);
                (handle.principal, handle.selected_e1)
            };
            let departed = {
                let mut told = self.inner.told.lock().unwrap();
                let info = told.entry(read.space).or_default();
                info.readers.insert(session);
                if let Some(overload) = info.read_probe.as_mut().and_then(|p| p.observe(read)) {
                    return Some(vec![Frame::wrap(frame.corr, &overload).ok()?]);
                }
                if info.silent_reads {
                    return Some(Vec::new());
                }
                if std::mem::take(&mut info.omit_next_read) {
                    return None;
                }
                info.departed
            };
            if departed.is_some_and(|(who, until)| who == device && read.after >= until) {
                let outcome = Outcome::NotFound;
                return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).ok()?]);
            }
            let max = usize::try_from(read.max).ok()?;
            let refused = {
                let mut unreadable = self.inner.unreadable.lock().unwrap();
                match unreadable.get_mut(&read.space) {
                    Some(left) if *left > 0 => {
                        *left -= 1;
                        true
                    }
                    _ => false,
                }
            };
            if refused {
                let late = self
                    .inner
                    .told
                    .lock()
                    .unwrap()
                    .get_mut(&read.space)
                    .is_some_and(|told| std::mem::take(&mut told.unrelated_end));
                if late {
                    let (mut out, through) =
                        self.read(read.space, read.after, 1, Some(principal)).await;
                    for item in &mut out {
                        item.corr = frame.corr;
                    }
                    let end = CursorEnd {
                        space: read.space,
                        through,
                        e1_available: None,
                    };
                    out.push(Frame::wrap(frame.corr, &end).ok()?);
                    out.push(Frame::wrap(u64::MAX, &end).ok()?);
                    return Some(out);
                }
                let outcome = Outcome::TargetUnavailable;
                return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).ok()?]);
            }
            let (mut out, through) = self
                .read(read.space, read.after, max, Some(principal))
                .await;
            // An older sequencer can read the page, commit one more
            // item, then put the new high-water mark on the old page.
            let late = self
                .inner
                .told
                .lock()
                .unwrap()
                .get_mut(&read.space)
                .and_then(|told| told.after_page.take());
            let through = match late {
                Some(notice) => self.sequence_notice(read.space, notice, None).await,
                None => through,
            };
            // Like dispatch in the shipping broker, correlate the entire page.
            for item in &mut out {
                item.corr = frame.corr;
            }
            let end = CursorEnd {
                e1_available: (max == 0)
                    .then(|| selected_e1 && !self.inner.replication_lag.load(Ordering::SeqCst)),
                space: read.space,
                through,
            };
            out.push(Frame::wrap(frame.corr, &end).ok()?);
            return Some(out);
        }
        if frame.is::<rtk_broker::wire::ReportsRead>() {
            use rtk_broker::wire::{KeptReports, Report, ReportsRead};
            let ReportsRead { space, taken } = frame.open().ok()?;
            let mut told = self.inner.told.lock().unwrap();
            let state = told.entry(space).or_default();
            state.kept_reads.push(taken);
            if let Some(overload) = state
                .kept_probe
                .as_mut()
                .and_then(|probe| probe.observe(taken))
            {
                return Some(vec![Frame::wrap(frame.corr, &overload).ok()?]);
            }
            if state.silent_kept {
                return None;
            }
            let reports: Vec<_> = state
                .kept_denials
                .iter()
                .filter(|_| taken == 0)
                .cloned()
                .map(Report::Denial)
                .collect();
            let through = taken.max(state.lost_through.unwrap_or_default()) + reports.len() as u64;
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &KeptReports {
                        lost_through: state.lost_through,
                        space,
                        reports,
                        through,
                    },
                )
                .ok()?,
            ]);
        }
        if frame.is::<SessionResume>() {
            let resume: SessionResume = frame.open().ok()?;
            for cursor in &resume.cursors {
                let mut told = self.inner.told.lock().unwrap();
                let state = told.entry(cursor.space).or_default();
                state.resumes += 1;
                if std::mem::take(&mut state.omit_resume) {
                    return None;
                }
            }
            if !resume.cursors.is_empty()
                && let Some(probe) = self.inner.resume_probe.lock().unwrap().as_mut()
                && let Some(overload) = probe.observe(resume.clone())
            {
                return Some(vec![Frame::wrap(frame.corr, &overload).ok()?]);
            }
            let refused = resume.cursors.iter().any(|cursor| {
                let mut busy = self.inner.busy.lock().unwrap();
                let left = busy.entry(cursor.space).or_default();
                std::mem::replace(left, left.saturating_sub(1)) > 0
            });
            if refused {
                let outcome = Outcome::TargetUnavailable;
                return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).ok()?]);
            }
            let mut out = Vec::new();
            for cursor in resume.cursors {
                let unreadable = {
                    let unreadable = self.inner.unreadable.lock().unwrap();
                    unreadable.get(&cursor.space).is_some_and(|left| *left > 0)
                };
                // As the product's broker: a space it can't read now it does not stream either.
                if unreadable || except == Some(cursor.space) {
                    continue;
                }
                {
                    let mut state = self.inner.state.lock().await;
                    if let Some(handle) = state.sessions.get_mut(&session) {
                        handle.spaces.insert(cursor.space);
                    }
                }
                let principal = {
                    let state = self.inner.state.lock().await;
                    state.sessions.get(&session).map(|handle| handle.principal)
                };
                let (frames, through) = self
                    .read(cursor.space, cursor.after, 100_000, principal)
                    .await;
                out.extend(frames);
                let end = CursorEnd {
                    e1_available: None,
                    space: cursor.space,
                    through,
                };
                out.push(Frame::wrap(0, &end).ok()?);
            }
            out.push(
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::Accepted {
                        seq: None,
                        data: None,
                    },
                )
                .ok()?,
            );
            return Some(out);
        }
        // A commit that says whom it adds and removes is sequenced like any other: who may make it
        // the members decide, and the real broker's checks have their own tests.
        let mut readmitted = None;
        let frame = if frame.is::<rtk_broker::wire::MembershipCommit>() {
            let commit: rtk_broker::wire::MembershipCommit = frame.open().ok()?;
            let kept = self.inner.kept.lock().unwrap().clone();
            if commit.removes.iter().any(|device| kept.contains(device)) {
                self.inner.refused_removals.fetch_add(1, Ordering::SeqCst);
                let outcome = Outcome::PolicyDenied;
                return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).unwrap()]);
            }
            readmitted = rtk_broker::wire::readmitted_device(&commit.adds, &commit.removes);
            let send = SendMessage {
                file_instruction: None,
                audit: None,
                parent_proof: None,
                header: commit.header,
                mls: commit.mls,
                device_generation: commit.device_generation,
            };
            Frame::wrap(frame.corr, &send).unwrap()
        } else {
            frame
        };
        if (frame.is::<SendMessage>() || frame.is::<SpaceCreate>())
            && self
                .inner
                .fence_next
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            let outcome = Outcome::Fenced;
            return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).unwrap()]);
        }
        if frame.is::<SpaceCreate>() {
            let create: SpaceCreate = frame.open().ok()?;
            let created = SpaceCreated {
                space: create.space,
                generation: Generation(1),
            };
            return Some(vec![Frame::wrap(frame.corr, &created).unwrap()]);
        }
        if frame.is::<SendMessage>() {
            let send: SendMessage = frame.open().ok()?;
            assert_ne!(
                except,
                Some(send.header.statement.space),
                "send on the wrong route"
            );
            self.inner.send_attempts.fetch_add(1, Ordering::SeqCst);
            if self
                .inner
                .overload_sends
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                if self.inner.hold_overloads.load(Ordering::SeqCst) {
                    return None;
                }
                if let Some(retry_after) = *self.inner.retry_after.lock().unwrap() {
                    return Some(vec![
                        Frame::wrap(frame.corr, &rtk_proto::Overloaded { retry_after }).unwrap(),
                    ]);
                }
                let trouble = self.inner.trouble.lock().unwrap().clone();
                let outcome = trouble.unwrap_or(Outcome::Overloaded);
                return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).unwrap()]);
            }
            {
                let mut state = self.inner.state.lock().await;
                if let Some(handle) = state.sessions.get_mut(&session) {
                    handle.spaces.insert(send.header.statement.space);
                }
            }
            let (header, mls) = (send.header.clone(), send.mls.clone());
            let reply = self
                .sequence(Some(session), device, frame.corr, send, readmitted)
                .await;
            if reply.is::<SendAccepted>() {
                let mut held = self.inner.held_answers.lock().unwrap();
                if held.space == Some(header.statement.space) {
                    held.answers.push((session, reply));
                    return None;
                }
            }
            if reply.is::<SendAccepted>()
                && self
                    .inner
                    .refuse_after_acceptance
                    .swap(false, Ordering::SeqCst)
            {
                let accepted: SendAccepted = reply.open().unwrap();
                let shown = Deliver {
                    annotation: accepted.annotation,
                    header,
                    mls,
                };
                let outcome = Outcome::PolicyDenied;
                return Some(vec![
                    Frame::wrap(0, &shown).unwrap(),
                    Frame::wrap(frame.corr, &Refused { outcome }).unwrap(),
                ]);
            }
            if reply.is::<SendAccepted>()
                && self
                    .inner
                    .unknown_next_acceptance
                    .swap(false, Ordering::SeqCst)
            {
                return Some(vec![
                    Frame::wrap(
                        frame.corr,
                        &Refused {
                            outcome: Outcome::OutcomeUnknown { reason: None },
                        },
                    )
                    .unwrap(),
                ]);
            }
            if reply.is::<SendAccepted>()
                && self
                    .inner
                    .drop_next_acceptance
                    .swap(false, Ordering::SeqCst)
            {
                return None;
            }
            return Some(vec![reply]);
        }
        let pages = *self.inner.journal_pages.lock().unwrap();
        if matches!(pages, JournalPage::Kept | JournalPage::Withheld) {
            if frame.is::<rtk_broker::wire::IdentitySubmit>() {
                let submit: rtk_broker::wire::IdentitySubmit = frame.open().ok()?;
                let receipt = self.keep_event(submit.event)?;
                let reply = rtk_broker::wire::IdentityReceipt { receipt };
                return Some(vec![Frame::wrap(frame.corr, &reply).ok()?]);
            }
            if frame.is::<rtk_broker::wire::IdentityLogRead>() {
                let read: rtk_broker::wire::IdentityLogRead = frame.open().ok()?;
                self.inner.identity_reads.lock().unwrap().push(read.clone());
                let after = match pages {
                    JournalPage::Withheld => u64::MAX,
                    _ => read.after,
                };
                let log = self.kept_after(read.principal, read.after, after)?;
                let answer = Frame::wrap(frame.corr, &log).ok()?;
                let mut held = self.inner.held_answers.lock().unwrap();
                if read.authority.is_none() && held.page == Some((read.principal, read.after)) {
                    held.answers.push((session, answer));
                    return None;
                }
                return Some(vec![answer]);
            }
        }
        // Every principal's identity journal holds one more controller statement than any read
        // reaches: a journal that never runs out.
        if frame.is::<rtk_broker::wire::IdentityLogRead>() {
            let read: rtk_broker::wire::IdentityLogRead = frame.open().ok()?;
            self.inner.identity_reads.lock().unwrap().push(read.clone());
            if pages == JournalPage::StallAfterFirst && read.after != 0 {
                return Some(Vec::new());
            }
            if pages == JournalPage::SlowOnce {
                self.serve_journal_pages(JournalPage::Genuine);
                tokio::time::sleep(std::time::Duration::from_secs(21)).await;
            }
            let position = read.after + 1;
            let at = rtk_types::Timestamp::from_millis(position);
            let event = rtk_proto::AuthorityEvent::ControllerSetChange(
                rtk_proto::SignedControllerStatement {
                    statement: rtk_proto::ControllerStatement {
                        principal: read.principal,
                        body: rtk_proto::ControllerStatementBody::ControllerChange {
                            base_version: 1,
                            change: rtk_proto::ControllerSetChange::SetThresholds {
                                use_threshold: 1,
                                change_threshold: 1,
                            },
                            proposed_at: at,
                        },
                        signed_at: at,
                    },
                    signatures: Vec::new(),
                },
            );
            let signer = self
                .inner
                .identity_signer
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| self.inner.key.clone());
            let receipt = Signed::sign(
                rtk_broker::wire::IdentitySequenced {
                    principal: read.principal,
                    position,
                    event: event.dedup_key().ok()?.0,
                    sequenced_at: self.inner.clock.now(),
                },
                &signer,
            )
            .ok()?;
            let entries = if pages == JournalPage::EmptyProgress {
                vec![]
            } else {
                vec![rtk_broker::wire::IdentityLogEntry { receipt, event }]
            };
            let progress = |through: u64, signer: &SigningKey| {
                Signed::sign(
                    rtk_broker::wire::IdentityLogProgress {
                        read_at: Some(self.inner.clock.now()),
                        principal: read.principal,
                        after: read.after,
                        through,
                        receipts: rtk_broker::wire::IdentityLogProgress::receipts(&entries).ok()?,
                    },
                    signer,
                )
                .ok()
            };
            let pages = *self.inner.journal_pages.lock().unwrap();
            let log = match pages {
                // Answered above.
                JournalPage::Kept | JournalPage::Withheld => return None,
                JournalPage::Genuine
                | JournalPage::SlowOnce
                | JournalPage::EmptyProgress
                | JournalPage::StallAfterFirst => rtk_broker::wire::IdentityLog {
                    progress: Some(progress(position, &signer)?),
                    entries,
                    through: position,
                },
                JournalPage::EmptyUnsigned { through } => rtk_broker::wire::IdentityLog {
                    entries: Vec::new(),
                    through,
                    progress: None,
                },
                JournalPage::Inflated { through } => rtk_broker::wire::IdentityLog {
                    progress: Some(progress(position, &signer)?),
                    entries,
                    through,
                },
                JournalPage::Forged { through } => {
                    let forger = SigningKey::generate(
                        &mut rtk_crypto::SeededRng::from_u64(4242),
                        rtk_crypto::KeyClass::Broker,
                    );
                    rtk_broker::wire::IdentityLog {
                        progress: Some(progress(through, &forger)?),
                        entries,
                        through,
                    }
                }
            };
            return Some(vec![Frame::wrap(frame.corr, &log).ok()?]);
        }
        if frame.is::<rtk_broker::wire::PeerDirectoryRead>() {
            let directory = Signed::sign(
                rtk_broker::wire::PeerDirectory {
                    peers: self.inner.peers.lock().unwrap().clone(),
                },
                &self.inner.key,
            )
            .ok()?;
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::PeerDirectoryResult { directory },
                )
                .ok()?,
            ]);
        }
        if frame.is::<Receipts>() {
            if let Ok(receipts) = frame.open::<Receipts>() {
                let about = receipts.receipts.iter().filter_map(|receipt| {
                    match receipt.statement.subject() {
                        ReceiptSubject::Message(message) => Some((message.space, message.seq)),
                        _ => None,
                    }
                });
                let about: Vec<_> = about.collect();
                // Several receipts for the same message in one frame are one attempt.
                if let Some((space, _)) = about.first()
                    && let Some((who, target, probe)) = self
                        .inner
                        .told
                        .lock()
                        .unwrap()
                        .get_mut(space)
                        .and_then(|info| info.report_probe.as_mut())
                    && *who == device
                    && about.iter().any(|(_, reported)| *reported == *target)
                    && let Some(overload) = probe.observe(())
                {
                    return Some(vec![Frame::wrap(frame.corr, &overload).ok()?]);
                }
                if about.iter().any(|(space, seq)| {
                    self.inner
                        .told
                        .lock()
                        .unwrap()
                        .get_mut(space)
                        .is_some_and(|t| t.omit_report.take_if(|target| *target == *seq).is_some())
                }) {
                    return None;
                }
                let spaces = about.iter().map(|(space, _)| *space);
                if let Some(outcome) = self.report_refused(spaces) {
                    return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).ok()?]);
                }
                self.inner.reported.lock().unwrap().extend(about);
                self.inner
                    .receipts
                    .fetch_add(receipts.receipts.len() as u64, Ordering::SeqCst);
                if self.inner.forward_receipts.load(Ordering::SeqCst) {
                    let state = self.inner.state.lock().await;
                    for receipt in receipts.receipts {
                        let ReceiptSubject::Message(message) = *receipt.statement.subject() else {
                            continue;
                        };
                        let sender = state
                            .spaces
                            .get(&message.space)
                            .and_then(|log| log.senders.get(&message.seq))
                            .copied();
                        let forwarded = Receipts {
                            receipts: vec![receipt],
                        };
                        for handle in state.sessions.values() {
                            if Some(handle.device) == sender {
                                let _ = handle.outbound.try_send(Frame::wrap(0, &forwarded).ok()?);
                            }
                        }
                    }
                }
            }
            let accepted = rtk_broker::wire::Accepted {
                seq: None,
                data: None,
            };
            return Some(vec![Frame::wrap(frame.corr, &accepted).ok()?]);
        }
        if frame.is::<Denial>() {
            let denial: Denial = frame.open().ok()?;
            if let Some(count) = self
                .inner
                .denial_refusals
                .lock()
                .unwrap()
                .get_mut(&denial.message)
                && *count < 2
            {
                *count += 1;
                let refused = Refused {
                    outcome: Outcome::Overloaded,
                };
                return Some(vec![Frame::wrap(frame.corr, &refused).ok()?]);
            }
            if let Some(outcome) = self.report_refused([denial.message.space]) {
                return Some(vec![Frame::wrap(frame.corr, &Refused { outcome }).ok()?]);
            }
            let state = self.inner.state.lock().await;
            let sender = state
                .spaces
                .get(&denial.message.space)
                .and_then(|log| log.senders.get(&denial.message.seq))
                .copied();
            if let Some(sender) = sender {
                for handle in state.sessions.values() {
                    if handle.device == sender {
                        let _ = handle.outbound.try_send(Frame::wrap(0, &denial).ok()?);
                    }
                }
            }
            let accepted = rtk_broker::wire::Accepted {
                seq: None,
                data: None,
            };
            return Some(vec![Frame::wrap(frame.corr, &accepted).ok()?]);
        }
        if frame.is::<AttemptAppend>() {
            if self.inner.withhold_evidence.load(Ordering::SeqCst) {
                return Some(Vec::new());
            }
            let append: AttemptAppend = frame.open().ok()?;
            return Some(vec![self.evidence(frame.corr, append).await]);
        }
        if frame.is::<rtk_broker::sequencer_key::KeyRequest>() {
            let request: rtk_broker::sequencer_key::KeyRequest = frame.open().ok()?;
            let key = rtk_proto::files::SequencerKey {
                space: request.space,
                generation: rtk_types::Generation(1),
                broker: self.inner.id,
                public: rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(
                    88,
                ))
                .public_key(),
                starts: rtk_types::Timestamp::UNIX_EPOCH,
                expires: rtk_types::Timestamp::from_millis(u64::MAX),
            };
            let signed = Signed::sign(key, &self.inner.key).ok()?;
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::Accepted {
                        seq: None,
                        data: Some(rtk_codec::to_vec(&signed).ok()?),
                    },
                )
                .ok()?,
            ]);
        }
        if frame.is::<rtk_broker::blob::BlobPut>() {
            let put: rtk_broker::blob::BlobPut = frame.open().ok()?;
            self.inner
                .blobs
                .lock()
                .unwrap()
                .insert((put.space, put.blob, put.index), put.chunk);
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::Accepted {
                        seq: None,
                        data: None,
                    },
                )
                .ok()?,
            ]);
        }
        if frame.is::<rtk_broker::blob::BlobSeal>() {
            let input: rtk_broker::blob::BlobSeal = frame.open().ok()?;
            let chunks = self.inner.blobs.lock().unwrap();
            let mut hash = rtk_crypto::Sha256Stream::new();
            for index in 0..input.chunks {
                hash.update(chunks.get(&(input.space, input.blob, index))?);
            }
            if hash.finish() != input.blob {
                return Some(vec![
                    Frame::wrap(
                        frame.corr,
                        &Refused {
                            outcome: Outcome::DecryptFailed,
                        },
                    )
                    .ok()?,
                ]);
            }
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::Accepted {
                        seq: None,
                        data: None,
                    },
                )
                .ok()?,
            ]);
        }
        if frame.is::<rtk_broker::blob::BlobGet>()
            || frame.is::<rtk_broker::sequencer_key::FileRead>()
        {
            let input: rtk_broker::blob::BlobGet =
                if frame.is::<rtk_broker::sequencer_key::FileRead>() {
                    frame
                        .open::<rtk_broker::sequencer_key::FileRead>()
                        .ok()?
                        .get
                } else {
                    frame.open().ok()?
                };
            let chunks = self.inner.blobs.lock().unwrap();
            let chunk = chunks.get(&(input.space, input.blob, input.index))?.clone();
            let count = chunks
                .keys()
                .filter(|(space, hash, _)| *space == input.space && *hash == input.blob)
                .count() as u32;
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::blob::BlobChunk {
                        blob: input.blob,
                        index: input.index,
                        chunks: count,
                        chunk,
                    },
                )
                .ok()?,
            ]);
        }
        if frame.is::<rtk_broker::blob::BlobDelete>() {
            let input: rtk_broker::blob::BlobDelete = frame.open().ok()?;
            self.inner
                .blobs
                .lock()
                .unwrap()
                .retain(|(space, hash, _), _| *space != input.space || *hash != input.blob);
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::Accepted {
                        seq: None,
                        data: None,
                    },
                )
                .ok()?,
            ]);
        }
        if frame.is::<rtk_broker::wire::ApprovalConsumptionQuery>() {
            let query: rtk_broker::wire::ApprovalConsumptionQuery = frame.open().ok()?;
            let head = self
                .inner
                .journal
                .head(Scope::Space(query.space))
                .await
                .ok()?;
            let mut position = 1;
            let mut consumed = false;
            while position <= head.position {
                let entries = self
                    .inner
                    .journal
                    .read_from(Scope::Space(query.space), position, 128)
                    .await
                    .ok()?;
                if entries.is_empty() {
                    break;
                }
                position = entries.last()?.position() + 1;
                for entry in entries {
                    if let Ok(EvidenceEvent::Attempt(attempt)) =
                        EvidenceEvent::from_body(entry.body())
                    {
                        consumed |= attempt.approvals().contains(&query.approval);
                    }
                }
            }
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::ApprovalConsumptionStatus { consumed },
                )
                .ok()?,
            ]);
        }
        if frame.is::<rtk_broker::quorum::QuorumWatch>() {
            let watch: rtk_broker::quorum::QuorumWatch = frame.open().ok()?;
            let answer = self.inner.quorum_answers.lock().unwrap().pop_front();
            let answer = match answer.unwrap_or(Ok(rtk_broker::quorum::QuorumDecision::Fired)) {
                Ok(decision) => Frame::wrap(
                    frame.corr,
                    &rtk_broker::quorum::QuorumState {
                        space: watch.space,
                        id: watch.id,
                        decision,
                        arrived: Default::default(),
                    },
                ),
                Err(outcome) => Frame::wrap(frame.corr, &Refused { outcome }),
            };
            return Some(vec![answer.ok()?]);
        }
        if frame.is::<rtk_broker::wire::AuthorityHeadsRead>() {
            return Some(vec![
                Frame::wrap(
                    frame.corr,
                    &rtk_broker::wire::AuthorityHeads {
                        heads: vec![],
                        events: vec![],
                    },
                )
                .ok()?,
            ]);
        }
        // A replacement says which files it lacks. This broker keeps none.
        if frame.op == rtk_broker::succession::FILES {
            let lacks = rtk_broker::blob::FileRecovery::default();
            return Some(vec![Frame {
                body: rtk_codec::to_vec(&lacks).ok()?,
                ..frame.clone()
            }]);
        }
        if frame.is::<SessionClose>() {
            *end = true;
            return None;
        }
        Some(vec![
            Frame::wrap(
                frame.corr,
                &Refused {
                    outcome: Outcome::Malformed,
                },
            )
            .ok()?,
        ])
    }

    async fn evidence(&self, corr: u64, append: AttemptAppend) -> Frame {
        let reconciliation = matches!(&append.event, EvidenceEvent::Reconciliation(_)).then(|| {
            self.signs(rtk_proto::ReconciliationCommit {
                space: append.space,
                event: append.event.dedup_key().unwrap(),
            })
            .signature
        });
        let attempt_id = match &append.event {
            EvidenceEvent::Attempt(a) => a.record().statement.attempt_id,
            EvidenceEvent::Outcome(o) => o.statement.attempt_id,
            EvidenceEvent::Reconciliation(r) => r.statement.attempt_id,
            EvidenceEvent::ApprovalConsumption(_) => rtk_types::AttemptId::from_bytes([0; 16]),
        };
        {
            let mut state = self.inner.state.lock().await;
            if self.ensure_space(&mut state, append.space).await.is_err() {
                return Frame::wrap(
                    corr,
                    &Refused {
                        outcome: Outcome::JournalUnavailable,
                    },
                )
                .unwrap();
            }
        }
        let signer = match &append.event {
            EvidenceEvent::Reconciliation(record) => Some(record.statement.reconciler),
            EvidenceEvent::Attempt(a) if a.standalone_disclosure() => {
                Some(a.record().statement.executor)
            }
            _ => None,
        };
        if let Some(device) = signer
            && let Some(key) = self.device_key(device)
        {
            let registered = async {
                let mut tx = self
                    .inner
                    .primary
                    .begin_apply(
                        rtk_store::JournalKind::Evidence,
                        Scope::Space(append.space),
                        Some(self.lease()),
                    )
                    .await?;
                tx.put(rtk_store::device_key_id(device), key.to_bytes().to_vec())
                    .await?;
                tx.commit().await
            }
            .await;
            if registered.is_err() {
                return Frame::wrap(
                    corr,
                    &Refused {
                        outcome: Outcome::JournalUnavailable,
                    },
                )
                .unwrap();
            }
        }
        let result = rtk_store::commit_evidence_event(
            &self.inner.primary,
            &self.inner.journal,
            append.space,
            self.lease(),
            &append.event,
            self.inner.compute.clone(),
            accept_all::<P::ApplyTxn>,
            &apply_nothing::<P::ApplyTxn>,
        )
        .await;
        if let Ok(AppendOutcome::Committed(_)) = &result {
            match &append.event {
                EvidenceEvent::Reconciliation(record) => {
                    self.inner
                        .gaps
                        .lock()
                        .unwrap()
                        .remove(&record.statement.request_id);
                }
                EvidenceEvent::Outcome(outcome)
                    if outcome.statement.status == rtk_proto::OutcomeStatus::Done
                        && self
                            .inner
                            .gaps
                            .lock()
                            .unwrap()
                            .contains(&outcome.statement.request_id) =>
                {
                    let entries = self.evidence_entries(append.space).await;
                    if entries.iter().any(|entry| {
                        matches!(
                            EvidenceEvent::from_body(entry.body()),
                            Ok(EvidenceEvent::Attempt(a))
                                if a.record().statement.effect_class == rtk_types::EffectClass::E2
                                    && outcome.statement.matches_attempt(&a.record().statement)
                        )
                    }) {
                        self.inner
                            .gaps
                            .lock()
                            .unwrap()
                            .remove(&outcome.statement.request_id);
                    }
                }
                _ => {}
            }
        }
        if result.is_ok()
            && matches!(append.event, EvidenceEvent::Attempt(_))
            && let Some((clock, by)) = self.inner.after_attempt.lock().unwrap().take()
        {
            clock.advance(by);
        }
        match result {
            Ok(AppendOutcome::Committed(head)) => Frame::wrap(
                corr,
                &AttemptAck {
                    commit: None,
                    reconciliation,
                    attempt_id,
                    position: head.position,
                    deduplicated: false,
                },
            )
            .unwrap(),
            Ok(AppendOutcome::Deduplicated(entry)) => Frame::wrap(
                corr,
                &AttemptAck {
                    commit: None,
                    reconciliation,
                    attempt_id,
                    position: entry.position(),
                    deduplicated: true,
                },
            )
            .unwrap(),
            Err(StoreError::Fenced) => Frame::wrap(
                corr,
                &Refused {
                    outcome: Outcome::Fenced,
                },
            )
            .unwrap(),
            Err(error) => Frame::wrap(
                corr,
                &Refused {
                    outcome: error.outcome(),
                },
            )
            .unwrap(),
        }
    }

    async fn sequence(
        &self,
        session: Option<u64>,
        device: DeviceId,
        corr: u64,
        send: SendMessage,
        readmitted: Option<DeviceId>,
    ) -> Frame {
        let refuse = |outcome| Frame::wrap(corr, &Refused { outcome }).unwrap();
        let header = send.header.statement.clone();
        if header.sender_device != device {
            return refuse(Outcome::PolicyDenied);
        }
        // A clear message is taken as it comes: what a member makes of it is the members' to
        // decide, and the real broker's checks have their own tests.
        let epoch = if let Ok(clear) = rtk_proto::ClearMessage::decode(&send.mls) {
            clear.epoch()
        } else {
            // The real broker's reader: an external commit is a public message, whose data MLS's own
            // types don't show.
            let Ok(envelope) = rtk_broker::mls::read_envelope(
                send.header.frame_content(&send.mls).unwrap_or_default(),
            ) else {
                return refuse(Outcome::Malformed);
            };
            if envelope.space != header.space
                || envelope.authenticated_data != send.header.aad().unwrap()
            {
                return refuse(Outcome::HeaderMismatch);
            }
            envelope.epoch
        };
        let Ok(digest) = send.header.digest() else {
            return refuse(Outcome::Malformed);
        };
        let now = self.inner.clock.now();
        let mut state = self.inner.state.lock().await;
        if self.ensure_space(&mut state, header.space).await.is_err() {
            return refuse(Outcome::TargetUnavailable);
        }
        let named: BTreeSet<_> = match &header.audience {
            rtk_proto::Audience::Principals(named) if header.kind == rtk_types::Kind::Request => {
                let of = state.sessions.values();
                of.filter(|session| named.contains(&session.principal))
                    .map(|session| session.device)
                    .collect()
            }
            _ => BTreeSet::new(),
        };
        if let Some(action) = send.audit {
            state.send_audit.insert(digest, action);
        }
        let log = state.spaces.get_mut(&header.space).unwrap();
        let request = SendRequest {
            sender_device: header.sender_device,
            space: header.space,
            request: header.request_id,
            idempotency_key: header.idempotency_key,
            generation: log.sequencer.generation(),
            holder: log.sequencer.holder(),
            header_digest: digest,
        };
        let decision = match log.sequencer.accept(now, request.clone()) {
            Ok(decision) => decision,
            Err(error) => return refuse(error.outcome()),
        };
        let acceptance = match decision {
            SequencerDecision::Overloaded { retry_after, .. } => {
                return Frame::wrap(corr, &Overloaded { retry_after }).unwrap();
            }
            SequencerDecision::Deduplicated(prior) => {
                // The earlier result of a retried send.
                let items = self
                    .inner
                    .primary
                    .read_space_from(header.space, prior.seq, 1)
                    .await
                    .unwrap();
                let deliver: Deliver = rtk_codec::from_slice(&items[0].ciphertext).unwrap();
                let receipt = self.accepted_receipt(&deliver, now);
                return Frame::wrap(
                    corr,
                    &SendAccepted {
                        receipt,
                        annotation: deliver.annotation,
                        wake: None,
                        deduplicated: true,
                    },
                )
                .unwrap();
            }
            SequencerDecision::Accepted(acceptance) => acceptance,
        };
        if epoch != log.epoch {
            return refuse(Outcome::EpochStale);
        }
        // A claim is fenced by its generation (§14.2).
        let mut claim_record = None;
        if header.claimed_state_change == Some(StateChange::Claim) {
            let effect_class = log
                .effects
                .get(&header.request_id)
                .copied()
                .unwrap_or(EffectClass::E3);
            let coordinator = log
                .claims
                .entry(header.request_id)
                .or_insert_with(|| ClaimCoordinator::new(header.request_id));
            coordinator.set_quorum(QuorumStatus::Established);
            let expected = coordinator.next_generation().next();
            if expected != Some(header.claim_generation) {
                return refuse(Outcome::Fenced);
            }
            if coordinator
                .acquire(device, now, DurationMs::from_mins(10))
                .is_err()
            {
                return refuse(Outcome::Fenced);
            }
            claim_record = Some((header.request_id, header.claim_generation, effect_class));
        }
        // A renewal or a result is fenced by the claim it names (§10.4, §14.2): a result closes
        // its request (named through `parent_request`) only from the current holder.
        let fenced_request = match header.claimed_state_change {
            Some(StateChange::Renew | StateChange::Decline) => Some(header.request_id),
            Some(StateChange::Complete | StateChange::Cancel | StateChange::DeadLetter) => {
                header.parent_request
            }
            _ => None,
        };
        if let Some(request) = fenced_request
            && !self.inner.unfenced_results.load(Ordering::SeqCst)
        {
            let current = log.claims.get(&request).is_some_and(|coordinator| {
                coordinator
                    .check(device, header.claim_generation, now)
                    .is_ok()
            });
            if !current {
                return refuse(Outcome::Fenced);
            }
        }
        if header.kind == rtk_types::Kind::Request
            && let Some(class) = header.effect_class
        {
            log.effects.insert(header.request_id, class);
        }
        if !named.is_empty() {
            log.willing.insert(header.request_id, named);
        }
        // As the broker does: it alone says that whoever was asked has declined.
        let claim_exhausted = header.claimed_state_change == Some(StateChange::Decline)
            && log
                .willing
                .get_mut(&header.request_id)
                .is_some_and(|willing| willing.remove(&device) && willing.is_empty());
        // As the broker does: no item is dated before the one it follows.
        let now = now.max(log.last_at);
        log.last_at = now;
        let joined = header.wake_requested != WakeLevel::None
            && self
                .inner
                .joined_wakes
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
        let withheld = header.wake_requested != WakeLevel::None
            && self
                .inner
                .ungranted_wakes
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
        let annotation = Signed::sign(
            DeliveryAnnotation {
                wake_window: (!withheld && !joined && header.wake_requested != WakeLevel::None)
                    .then(|| {
                        // Like the real broker, start the interval on its first charge.
                        let duration = DurationMs::from_secs(60);
                        let start = log.wake_starts.entry(device).or_insert(now);
                        if now.saturating_since(*start) >= duration {
                            *start = now;
                        }
                        (*start, duration)
                    }),
                readmitted,
                claim_exhausted,
                proven_parent: None,
                request_hop_limit: None,
                space: header.space,
                seq: acceptance.seq,
                generation: acceptance.generation,
                delivered_at: now,
                wake_granted: if withheld || joined {
                    WakeLevel::None
                } else {
                    header.wake_requested
                },
                header_digest: digest,
                epoch,
                franking_tag: rtk_crypto::broker_tag(
                    &self.inner.franking,
                    &header.content_commitment,
                    &FrankingContext {
                        sender: header.sender_device,
                        space: header.space,
                        epoch,
                        seq: acceptance.seq,
                    },
                ),
            },
            &self.inner.key,
        )
        .unwrap();
        let deliver = Deliver {
            annotation: annotation.clone(),
            header: send.header.clone(),
            mls: send.mls.clone(),
        };
        let dedup = DedupKey(rtk_crypto::sha256(
            &rtk_codec::to_vec(&request.key()).unwrap(),
        ));
        let mut txn = match self
            .inner
            .primary
            .sequenced(header.space, self.lease())
            .await
        {
            Ok(txn) => txn,
            Err(error) => return refuse(error.outcome()),
        };
        let item = match txn
            .append_ciphertext(dedup, rtk_codec::to_vec(&deliver).unwrap())
            .await
        {
            Ok(item) => item,
            Err(error) => return refuse(error.outcome()),
        };
        assert_eq!(
            item.seq, acceptance.seq,
            "store and sequencer agree on the sequence"
        );
        if let Some((request_id, generation, effect_class)) = claim_record {
            let executor_key = self.device_key(device);
            if let Some(executor_key) = executor_key
                && let Err(error) = txn
                    .put_claim(SeqClaim {
                        request: request_id,
                        generation,
                        executor: device,
                        executor_key,
                        effect_class,
                        claimable_at: now,
                        closed_at: None,
                    })
                    .await
            {
                return refuse(error.outcome());
            }
        }
        if let Err(error) = txn.commit().await {
            return refuse(error.outcome());
        }
        let log = state.spaces.get_mut(&header.space).unwrap();
        log.sequencer.commit(request, &decision).unwrap();
        if header.op_class == OpClass::Membership {
            log.epoch += 1;
        }
        log.senders.insert(acceptance.seq, device);
        if joined {
            self.inner
                .told
                .lock()
                .unwrap()
                .entry(header.space)
                .or_default()
                .joined
                .insert(acceptance.seq);
        }
        self.inner.accepted.fetch_add(1, Ordering::SeqCst);
        let replacement = self
            .inner
            .told
            .lock()
            .unwrap()
            .get(&header.space)
            .and_then(|told| told.instead.get(&acceptance.seq))
            .cloned();
        for (number, handle) in &state.sessions {
            if Some(*number) != session && handle.spaces.contains(&header.space) {
                let frame = match &replacement {
                    Some(None) => continue,
                    Some(Some(notice)) => Frame::wrap(0, notice).unwrap(),
                    None => delivery_frame(&deliver, handle.principal, joined, &self.inner.key),
                };
                let _ = handle.outbound.try_send(frame);
            }
        }
        let receipt = self.accepted_receipt(&deliver, now);
        Frame::wrap(
            corr,
            &SendAccepted {
                receipt,
                annotation,
                wake: None,
                deduplicated: false,
            },
        )
        .unwrap()
    }

    fn device_key(&self, device: DeviceId) -> Option<VerifyingKey> {
        self.inner.keys.lock().unwrap().get(&device).copied()
    }

    /// Record a device's key, as session authentication does.
    pub fn register_device(&self, device: DeviceId, key: VerifyingKey) {
        self.inner.keys.lock().unwrap().insert(device, key);
    }

    fn accepted_receipt(&self, deliver: &Deliver, now: rtk_types::Timestamp) -> Signed<Receipt> {
        Signed::sign(
            Receipt::new(
                ReceiptKind::AcceptedByBroker,
                ReceiptSubject::Message(deliver.annotation.statement.message_ref()),
                Issuer::Broker(self.inner.id),
                now,
            )
            .unwrap(),
            &self.inner.key,
        )
        .unwrap()
    }
}

fn rand_bytes(seed: u64) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&seed.to_be_bytes());
    bytes[8..].copy_from_slice(&seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
    bytes
}

/// A connector that opens in-memory sessions with the test broker.
pub struct MemoryConnector<P, J> {
    broker: TestBroker<P, J>,
    except: Option<SpaceId>,
}

impl<P, J> MemoryConnector<P, J> {
    pub fn except(mut self, space: SpaceId) -> Self {
        self.except = Some(space);
        self
    }
}

impl<P, J> Connector for MemoryConnector<P, J>
where
    P: PrimaryStore + JournalApplier + Send + Sync + 'static,
    J: JournalStore + Send + Sync + 'static,
{
    type Transport = MemoryTransport;

    async fn connect(&mut self) -> rtk_sdk::Result<(MemoryTransport, Option<[u8; 32]>)> {
        let (client, server) = MemoryTransport::pair(SESSION_QUEUE, MAX_FRAME_LEN);
        self.broker.serve_route(server, None, self.except);
        Ok((client, None))
    }
}

/// The server side of a WSS session: frames as binary WebSocket messages over TLS.
pub struct WsServerTransport<S> {
    socket: tokio_tungstenite::WebSocketStream<S>,
    established: bool,
}

impl<S> FrameTransport for WsServerTransport<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    fn max_frame_len(&self) -> usize {
        MAX_FRAME_LEN
    }

    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        let ready = frame.is::<SessionReady>();
        let bytes = frame.encode()?;
        self.socket
            .send(tokio_tungstenite::tungstenite::Message::Binary(
                bytes.into(),
            ))
            .await
            .map_err(|_| TransportError::Closed)?;
        self.established |= ready;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Frame, TransportError> {
        loop {
            match self.socket.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(bytes))) => {
                    if self.established {
                        // The real broker receives the signed batch directly after the
                        // handshake. Only the generic FrameTransport uses an envelope.
                        let batch = rtk_codec::from_slice_with_limits::<Signed<FrameBatch>>(
                            &bytes,
                            rtk_codec::Limits {
                                max_size: MAX_FRAME_LEN,
                                ..rtk_codec::Limits::DEFAULT
                            },
                        )
                        .map_err(rtk_proto::ProtoError::from)?;
                        return SessionBatch::wrap(&batch).map_err(|_| TransportError::Closed);
                    }
                    return Ok(Frame::decode(&bytes, MAX_FRAME_LEN)?);
                }
                Some(Ok(tokio_tungstenite::tungstenite::Message::Ping(_)))
                | Some(Ok(tokio_tungstenite::tungstenite::Message::Pong(_))) => continue,
                _ => return Err(TransportError::Closed),
            }
        }
    }
}

impl<P, J> TestBroker<P, J>
where
    P: PrimaryStore + JournalApplier + Send + Sync + 'static,
    J: JournalStore + Send + Sync + 'static,
{
    /// Listen for WSS sessions on a loopback port with a certificate from `ca`; the session
    /// proof must bind the TLS exporter of the connection it arrives on.
    pub async fn listen_wss(&self, ca: &rtk_testkit::TestCa) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
        let broker = self.clone();
        let mut tasks = self.inner.tasks.lock().unwrap();
        tasks.spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let Ok(tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut exporter = [0u8; 32];
                let bound = tls
                    .get_ref()
                    .1
                    .export_keying_material(&mut exporter, rtk_sdk::EXPORTER_LABEL, None)
                    .is_ok();
                let Ok(socket) = tokio_tungstenite::accept_async(tls).await else {
                    continue;
                };
                broker.serve(
                    WsServerTransport {
                        socket,
                        established: false,
                    },
                    bound.then_some(exporter),
                );
            }
        });
        port
    }
}
