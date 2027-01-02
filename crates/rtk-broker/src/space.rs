//! The single-writer actor of one space (§15.1) and its fan-out.
//!
//! Each space has exactly one actor task. Connection tasks prepare requests in parallel
//! (decoding, header-signature verification on the compute pool, MLS framing checks) and hand
//! them to the actor through a bounded mailbox; a full mailbox answers `overloaded` with a retry
//! delay at once (§15.2). The actor makes the space's serial decisions, each inside one
//! `rtk-store` sequenced transaction that locks the space's fence row first and re-reads every
//! stored input under that lock (§19): acceptance, scoped send deduplication and scheduling
//! through `rtk-delivery`'s [`Sequencer`] machine, the roster and epoch, request ancestry, claims
//! through `rtk-delivery`'s [`ClaimCoordinator`], receipts and cursors. One ciphertext is stored
//! per item and each recipient's queue holds pointers into the space log (§15.1); a recipient
//! past its queue limit stops getting pointers and catches up by cursor (§15.2).
//!
//! After a commit the item goes to the space's fan-out task through a bounded channel. The
//! fan-out signs each recipient class's frame once on the compute pool and offers the shared
//! item to every subscribed session's bounded channel; a full channel marks that session lagging
//! instead of queueing. The sequencer machine's schedule is the fan-out backlog: when fan-out
//! falls behind by the configured queue limit, new sends get `overloaded`.
//!
//! Failpoints: `broker.before_send_commit`, `broker.after_send_commit`, and
//! `broker.before_membership_commit` for a commit of the space's group.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rtk_delivery::{
    Acceptance, Claim, ClaimCoordinator, ClaimState, ParentAncestry, QuorumStatus, SendKey,
    SendRequest, Sequencer, SequencerConfig, SequencerDecision, StoredAcceptance,
    validate_header_ancestry,
};
use rtk_env::log::{Step, note};
use rtk_proto::{
    AncestryDigest, AttemptAck, Audience, BurnAuthorization, BurnNotice, EvidenceEvent, Frame,
    Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts, Scope, SendAccepted, SendMessage,
    SessionId, Signed, StateChange,
};
use rtk_store::{
    JournalApplier, JournalKind, JournalStore, PrimaryStore, SeqClaim, SequencedTxn,
    SequencerLease, StateTable,
};
use rtk_types::{
    DeviceId, Discoverability, DurationMs, EffectClass, Generation, HeaderDigest, Kind, MessageRef,
    OpClass, Outcome, PrincipalId, RequestId, Seq, SpaceId, Timestamp, WakeLevel,
};
use rtk_wake::{
    CycleDecision, WakeBudgetLedger, WakeCoalescer, WakeCycleDetector, WakeGrantInput, WakeRequest,
    grant_wake,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::acknowledgment::Acknowledgments;
use crate::closure::Closure;
use crate::context::{Caller, Shared, Standing};
use crate::error::{BrokerError, BrokerResult};
use crate::hub::{LiveItem, Subscriber};
use crate::identity_admission::Vouched;
use crate::journal::{
    AuthorityChanges, ControlEntry, SpaceState, control_key, next_control_key, policy_key,
    space_state_key,
};
use crate::mls::{ContentType, Envelope};
use crate::policy::{SpacePolicy, authorize, holds, rights, wake_rights};
use crate::wire::{
    Accepted, AuthorityAck, CommitRecord, LogRecord, MembershipCommit, MessageRecord, Notice,
    NoticeRecord, PolicyChange, Recipient, Report, Roster, RosterEntry, SpaceCreate, SpaceCreated,
    classes, decode, encode, frame, notice_dedup_key, send_dedup_key, state_key,
};
#[path = "compact/agree.rs"]
mod agree;
#[path = "retention.rs"]
mod retention;
pub(crate) use retention::{retention_envelope, start as start_retention};

type Reader = (crate::DeviceAddress, rtk_crypto::VerifyingKey);

/// Only a commit that passed local checks needs a trip to a foreign home.
/// No reservation survives that trip. The actor judges the whole commit again.
pub(crate) enum CommitReply {
    Accepted(Box<SendAccepted>),
    AskHomes(Box<MembershipCommit>, Envelope),
}

/// What a space actor is asked to do.
pub(crate) enum Command {
    RetentionTick,
    /// A sweep must settle pending policy changes through the actor so
    /// the in-memory policy and the database advance together.
    SettleFiles {
        reply: oneshot::Sender<BrokerResult<()>>,
    },
    Observe {
        at: Timestamp,
        custody: Option<(Reader, Seq)>,
        witnessed: Option<Seq>,
        reply: oneshot::Sender<BrokerResult<Observed>>,
    },
    SecretRevocation {
        credential: Box<rtk_proto::Signed<rtk_proto::PrincipalCredential>>,
        event: rtk_proto::AuthorityEvent,
        reply: oneshot::Sender<BrokerResult<crate::wire::SecretRevocationAck>>,
    },
    ForceClose {
        caller: Caller,
        change: crate::request_control::ForceClose,
        reply: oneshot::Sender<BrokerResult<crate::request_control::ForceClosed>>,
    },
    Floor {
        caller: Caller,
        change: crate::floor::FloorChange,
        reply: oneshot::Sender<BrokerResult<crate::floor::FloorStatus>>,
    },
    Quorum {
        caller: Caller,
        watch: crate::quorum::QuorumWatch,
        reply: oneshot::Sender<BrokerResult<crate::quorum::QuorumState>>,
    },
    BudgetSettle {
        caller: Caller,
        settle: crate::wire::BudgetSettle,
        reply: oneshot::Sender<BrokerResult<crate::wire::BudgetSettled>>,
    },
    /// Fence queued commands without keeping an ended session's admission
    /// permit and outbox alive while an earlier command waits.
    Session {
        closer: Arc<crate::hub::Closer>,
        expires: Timestamp,
        command: Box<Command>,
    },
    Deliver {
        recipient: Recipient,
        seqs: Vec<Seq>,
        reply: oneshot::Sender<BrokerResult<Vec<crate::wire::ViewClass>>>,
    },
    MemberTransport {
        /// This is no space but where the webhooks for one at a partner are kept.
        abroad: bool,
        device: DeviceId,
        operation: crate::member_hook::Operation,
        reply: oneshot::Sender<BrokerResult<Seq>>,
    },
    ReadClaim {
        caller: Caller,
        message: rtk_types::MessageRef,
        request: crate::read_claim::ReadClaimRequest,
        reply: oneshot::Sender<BrokerResult<crate::read_claim::ReadClaimGrant>>,
    },
    DeliveryState {
        target: rtk_types::MessageRef,
        device: DeviceId,
        reply: oneshot::Sender<BrokerResult<Option<rtk_retention::copy::CopyState>>>,
    },
    Create {
        caller: Caller,
        create: SpaceCreate,
        reply: oneshot::Sender<BrokerResult<SpaceCreated>>,
    },
    Send {
        caller: Caller,
        message: Box<SendMessage>,
        /// A parent sequenced by another broker, already proven.
        parent: Option<ParentAncestry>,
        bundled: bool,
        /// None checks the submission and returns only a prior receipt.
        decision: Option<(crate::metadata::Decision, Box<Prepared>)>,
        reply: oneshot::Sender<BrokerResult<SendReply>>,
    },
    /// What `caller`, or anyone, may read of a transparent space here.
    Reading {
        caller: Option<Caller>,
        reply: oneshot::Sender<BrokerResult<crate::posts::Reading>>,
    },
    ModeratePost {
        caller: Caller,
        moderation: crate::wire::PostModeration,
        reply: oneshot::Sender<BrokerResult<()>>,
    },
    /// Whether the space exists here (this broker sequences it).
    Exists {
        reply: oneshot::Sender<BrokerResult<bool>>,
    },
    Commit {
        caller: Caller,
        commit: Box<MembershipCommit>,
        envelope: Envelope,
        vouched: Option<Vouched>,
        reply: oneshot::Sender<BrokerResult<CommitReply>>,
    },
    IdentityMembership {
        caller: Caller,
        permission: Signed<crate::identity_admission::JournalPermission>,
        vouched: Vouched,
        reply: oneshot::Sender<BrokerResult<crate::wire::IdentityMembershipAccepted>>,
    },
    Subscribe {
        caller: Caller,
        /// The last position the device has.
        after: Seq,
        subscriber: std::sync::Weak<Subscriber>,
        reply: oneshot::Sender<BrokerResult<Subscribed>>,
    },
    /// Whether, and what, the caller may read of the space after `after`.
    Member {
        caller: Caller,
        after: Seq,
        reply: oneshot::Sender<BrokerResult<Recipient>>,
    },
    GrantFence {
        caller: Caller,
        applied: Seq,
        reply: oneshot::Sender<BrokerResult<()>>,
    },
    /// A member's rights under the space's policy (a non-member gets the uniform not-found).
    Rights {
        caller: Caller,
        reply: oneshot::Sender<BrokerResult<BTreeSet<rtk_policy::Right>>>,
    },
    FileRead {
        caller: Caller,
        request: Box<crate::sequencer_key::FileRead>,
        visibility: crate::session::Visibility,
        reply: oneshot::Sender<BrokerResult<crate::blob::BlobChunk>>,
    },
    FileKey {
        caller: Caller,
        reply: oneshot::Sender<BrokerResult<Signed<rtk_proto::files::SequencerKey>>>,
    },
    CurrentPolicy {
        caller: Caller,
        reply: oneshot::Sender<BrokerResult<crate::retention_policy::Current>>,
    },
    Receipts {
        caller: Caller,
        receipts: Vec<Signed<Receipt>>,
        reply: oneshot::Sender<BrokerResult<()>>,
    },
    Denied {
        caller: Caller,
        denial: rtk_proto::Denial,
        reply: oneshot::Sender<BrokerResult<()>>,
    },
    /// What recipients reported of the calling device's messages while it was away.
    Reports {
        caller: Caller,
        taken: u64,
        reply: oneshot::Sender<BrokerResult<crate::wire::KeptReports>>,
    },
    Policy {
        caller: Caller,
        change: PolicyChange,
        retention: Option<(rtk_types::RetentionClass, Option<Seq>)>,
        reply: oneshot::Sender<BrokerResult<AuthorityAck>>,
    },
    Burn {
        caller: Caller,
        target: MessageRef,
        authorization: BurnAuthorization,
        reply: oneshot::Sender<BrokerResult<AuthorityAck>>,
    },
    JoinRequest {
        caller: Caller,
        request: rtk_types::RequestId,
        sealed: Vec<u8>,
        response: Option<Vec<u8>>,
        recipient: Option<PrincipalId>,
        reply: oneshot::Sender<BrokerResult<Accepted>>,
    },
    /// Take part in reducing the tombstones of the space (§8.6).
    Compact {
        caller: Caller,
        submit: Box<crate::compact::Submit>,
        reply: oneshot::Sender<BrokerResult<crate::compact::Open>>,
    },
    Readmitters {
        caller: Caller,
        reply: oneshot::Sender<BrokerResult<crate::wire::Readmitters>>,
    },
    /// The calling device asks to be taken out of the space (§12.4).
    Leave {
        refused: Option<Signed<crate::wire::RefusedWelcome>>,
        caller: Caller,
        read: Seq,
        reply: oneshot::Sender<BrokerResult<Accepted>>,
    },
    /// A redeemed join ticket opens the exchange its redeemer and its creator use (§13.8).
    #[cfg(feature = "gateway-links")]
    OpenJoinExchange {
        request: RequestId,
        requester: (PrincipalId, DeviceId),
        approver: (PrincipalId, DeviceId),
        expires: Timestamp,
        reply: oneshot::Sender<BrokerResult<()>>,
    },
    JoinCard {
        reply: oneshot::Sender<BrokerResult<Accepted>>,
    },
    BridgeHandoff {
        caller: Caller,
        registration: rtk_types::RegistrationId,
        invitation: Option<Vec<u8>>,
        offer: Option<Vec<u8>>,
        welcome: Option<Vec<u8>>,
        recipient: Option<PrincipalId>,
        reply: oneshot::Sender<BrokerResult<Accepted>>,
    },
    BridgeHandoffs {
        visibility: crate::session::Visibility,
        caller: Caller,
        reply: oneshot::Sender<BrokerResult<crate::wire::BridgeHandoffs>>,
    },
    Evidence {
        caller: Caller,
        approvals_through: Option<Seq>,
        event: EvidenceEvent,
        reply: oneshot::Sender<BrokerResult<AttemptAck>>,
    },
    /// Commit an authority event a hosted service owns (a link's end, a registration's
    /// removal) journal-first under this space's lease.
    Authority {
        event: rtk_proto::AuthorityEvent,
        reply: oneshot::Sender<BrokerResult<AuthorityAck>>,
    },
    /// Recover an inherited journal suffix without a new client command.
    Repair,
    /// The lease coordinator lost this space's lease: stop sequencing.
    LeaseLost,
}

/// A subscription's starting point: the subscriber's place in the roster, and the space's
/// burn decisions its queued frames are checked against.
#[derive(Clone, Debug)]
pub(crate) struct Subscribed {
    pub(crate) recipient: Recipient,
    pub(crate) burns: Arc<crate::hub::Burns>,
}

/// What either side of an exchange is handed when the other one ended it, or the broker did.
const DECLINED: &[u8] = b"ratatoskr.join.declined";
fn declined() -> Accepted {
    Accepted {
        seq: None,
        data: Some(DECLINED.to_vec()),
    }
}

pub(crate) enum SendReply {
    Accepted(Box<SendAccepted>),
    Preview,
    Changed(Box<SendMessage>),
}

/// A proposal only. The actor checks snapshot identity after refreshing under the fence.
pub(crate) struct Prepared {
    roster: Arc<Roster>,
    latest_join: Seq,
    recipients: Vec<DeviceId>,
    candidates: Vec<u8>,
    audience: Vec<u8>,
}

impl Prepared {
    /// Subscription changes and sends use the same space fence. A member can still
    /// read the full thread by cursor, including controls needed to follow its state.
    async fn subscriptions<T: SequencedTxn>(
        &mut self,
        txn: &mut T,
        header: &rtk_proto::PublicHeader,
        sender: DeviceId,
    ) -> BrokerResult<BTreeSet<PrincipalId>> {
        if header.audience != Audience::ThreadSubscribers {
            return Ok(BTreeSet::new());
        }
        let key = state_key("thread-unfollowed", header.thread.as_bytes());
        let mut absent: BTreeSet<PrincipalId> = txn
            .get(StateTable::Registers, key)
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?
            .unwrap_or_default();
        if let Some(StateChange::Subscription(follow)) = header.claimed_state_change {
            let member = self
                .roster
                .members
                .get(&sender)
                .ok_or_else(BrokerError::not_found)?;
            if follow {
                absent.remove(&member.principal);
            } else {
                absent.insert(member.principal);
            }
            txn.put(StateTable::Registers, key, encode(&absent)?)
                .await?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Delivery,
                "staged the sender's thread subscription",
                space = header.space,
                thread = header.thread,
                subscribed = follow
            );
        }
        if !absent.is_empty() && header.kind != Kind::Control {
            // Queue an author's own history for their other devices. Posting
            // changes neither their subscription nor eligibility for wakes or claims.
            let author = self
                .roster
                .members
                .get(&sender)
                .ok_or_else(BrokerError::not_found)?
                .principal;
            self.recipients.retain(|device| {
                self.roster.members.get(device).is_some_and(|entry| {
                    entry.principal == author || !absent.contains(&entry.principal)
                })
            });
            if absent.contains(&author) {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Delivery,
                    "kept the author's other devices in the queue for their own post",
                    space = header.space,
                    thread = header.thread
                );
            }
            self.audience = encode(&crate::acknowledgment::principals(
                &self.roster,
                &self.recipients,
                sender,
            ))?;
        }
        Ok(absent)
    }

    pub(crate) fn new(
        roster: Arc<Roster>,
        sender: DeviceId,
        targets: &Audience,
    ) -> BrokerResult<Box<Self>> {
        // An unknown device must not provoke work proportional to a private roster.
        // The actor still owns the uniform membership refusal and cold-start retry.
        let roster = if roster.members.contains_key(&sender) {
            roster
        } else {
            Arc::default()
        };
        let mut latest_join = Seq(0);
        let mut recipients = Vec::new();
        let mut devices = Vec::with_capacity(roster.members.len());
        for (&device, member) in &roster.members {
            devices.push(device);
            latest_join = latest_join.max(member.joined_at);
            if device != sender && crate::wire::addressed(targets, member.principal) {
                recipients.push(device);
            }
        }
        let audience = crate::acknowledgment::principals(&roster, &recipients, sender);
        Ok(Box::new(Self {
            roster,
            latest_join,
            recipients,
            candidates: encode(&devices)?,
            audience: encode(&audience)?,
        }))
    }
}

/// A handle to a running space actor.
#[derive(Clone)]
pub(crate) struct SpaceHandle {
    pub(crate) roster: tokio::sync::watch::Receiver<Arc<Roster>>,
    tx: mpsc::Sender<Command>,
    lease_lost: Arc<tokio::sync::Notify>,
    /// At most one evaluation through acceptance per covered space.
    pub(crate) evaluation: Arc<tokio::sync::Mutex<()>>,
}

impl SpaceHandle {
    /// Hand a command to the actor; a full mailbox is backpressure (`overloaded`).
    pub(crate) fn submit(&self, command: Command, retry_after: DurationMs) -> BrokerResult<()> {
        self.tx.try_send(command).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => BrokerError::Overloaded { retry_after },
            mpsc::error::TrySendError::Closed(_) => {
                BrokerError::refused(Outcome::TargetUnavailable)
            }
        })
    }

    /// One retained permit suffices. The actor checks current ownership when it wakes.
    pub(crate) fn signal_lease_loss(&self) {
        self.lease_lost.notify_one();
    }

    /// Hand a command that must not be dropped, waiting for room.
    pub(crate) async fn submit_wait(&self, command: Command) {
        let _ = self.tx.send(command).await;
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Whether this broker sequences `space`; an error when it cannot tell now.
pub(crate) async fn exists<P, J>(shared: &Arc<Shared<P, J>>, space: SpaceId) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (reply, response) = oneshot::channel();
    let retry = DurationMs::from_millis(shared.limits.retry_after_ms);
    handle(shared, space).submit(Command::Exists { reply }, retry)?;
    response
        .await
        .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?
}

/// The most control messages one custody observation lists.
const MAX_CONTROL_MARKS: usize = 256;

/// The most control messages one custody observation walks back over to find where the grants end.
const LOOK_BACK: usize = 1024;

/// Where the controls behind a space's signed grants start.
#[derive(Clone, Copy, Debug)]
struct AfterGrants {
    grants: Seq,
    /// The earliest one found behind them, and whether none is before it.
    first: Seq,
    complete: bool,
}

/// Look for the first control behind the grants at `through`, on from what is `known`. `None` where
/// there is none.
async fn after_grants(
    txn: &mut impl SequencedTxn,
    through: Seq,
    state: &SpaceState,
    known: Option<AfterGrants>,
) -> BrokerResult<Option<AfterGrants>> {
    if known.is_some_and(|known| known.complete) {
        return Ok(known);
    }
    let mut first = known.map(|known| known.first);
    let mut before = match first {
        Some(first) => control_entry(txn, first).await?.previous,
        None => state.controls,
    };
    for _ in 0..LOOK_BACK {
        let Some(seq) = before.filter(|seq| *seq > through) else {
            break;
        };
        first = Some(seq);
        before = control_entry(txn, seq).await?.previous;
    }
    Ok(first.map(|first| AfterGrants {
        grants: through,
        first,
        complete: before.is_none_or(|seq| seq <= through),
    }))
}

async fn control_entry(txn: &mut impl SequencedTxn, seq: Seq) -> BrokerResult<ControlEntry> {
    decode(
        &txn.get(StateTable::Registers, control_key(seq))
            .await?
            .ok_or(BrokerError::Failed("control chain broken"))?,
    )
}
async fn next_control(txn: &mut impl SequencedTxn, seq: Seq) -> BrokerResult<Option<Seq>> {
    txn.get(StateTable::Registers, next_control_key(seq))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()
}

/// What this broker can say of a space's log.
pub(crate) struct Observed {
    pub(crate) custody: Option<rtk_proto::custody::CustodyHead>,
    /// The last sequenced position, unknown when a restore closed the space.
    pub(crate) through: Option<Seq>,
    /// The time of the observation, never before an earlier one.
    pub(crate) at: Timestamp,
}

/// A signed freshness observation is an ordered clock read even on an idle space.
pub(crate) async fn observe<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    at: Timestamp,
    custody: Option<(Reader, Seq)>,
    witnessed: Option<Seq>,
) -> BrokerResult<Observed>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (reply, response) = oneshot::channel();
    handle(shared, space).submit(
        Command::Observe {
            at,
            custody,
            witnessed,
            reply,
        },
        DurationMs::from_millis(shared.limits.retry_after_ms),
    )?;
    response
        .await
        .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?
}

/// The entry of `device` of `principal` in the stored roster of `space` at this broker, if it is listed.
pub(crate) async fn listed<P, J>(
    shared: &Arc<Shared<P, J>>,
    (principal, device): (PrincipalId, DeviceId),
    space: SpaceId,
) -> BrokerResult<Option<RosterEntry>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let stored = shared.journals.primary.read_register(space, roster_key());
    let Some(bytes) = stored.await? else {
        return Ok(None);
    };
    Ok(decode::<Roster>(&bytes)?.member(principal, device).cloned())
}

/// A negative visibility check independent of the space mailbox (§13.9).
/// A positive result alone never authorizes a delivery. Missing rosters go
/// through the same departure lookup as private ones.
pub(crate) async fn stored_reader(
    primary: &impl PrimaryStore,
    caller: &Caller,
    space: SpaceId,
    after: Seq,
) -> BrokerResult<()> {
    let roster = primary
        .read_register(space, roster_key())
        .await?
        .map(|bytes| decode::<Roster>(&bytes))
        .transpose()?
        .unwrap_or_default();
    reader_in(primary, space, &roster, caller, after)
        .await
        .map(|_| ())
}

async fn reader_in(
    primary: &impl PrimaryStore,
    space: SpaceId,
    roster: &Roster,
    caller: &Caller,
    after: Seq,
) -> BrokerResult<Recipient> {
    let is_caller = |entry: &RosterEntry| {
        entry.matches_caller(caller, crate::wire::MemberKey::CurrentOrPrevious)
    };
    let slot = roster.slot(caller.principal, caller.device);
    let member = roster.members.get(&slot).filter(|entry| is_caller(entry));
    // A member that asks for nothing from before its stay needs no look at an earlier one.
    let earlier = member.is_none_or(|entry| after.0.saturating_add(1) < entry.joined_at.0);
    let left = match roster.departed.get(&slot) {
        Some(left) => Some(left.clone()),
        None if earlier => primary
            .read_register(space, crate::wire::departure_key(slot))
            .await?
            .map(|bytes| decode::<crate::wire::Departure>(&bytes))
            .transpose()?,
        None => None,
    };
    let left = left.as_ref().filter(|left| is_caller(&left.entry));
    let ended: Vec<_> = left.into_iter().flat_map(|left| left.stays()).collect();
    let starts = ended.iter().map(|stay| stay.joined_at);
    let next = starts.chain(member.map(|entry| entry.joined_at)).skip(1);
    let next = next.map(Some).chain([None]);
    let unread = ended.iter().zip(next).find(|(stay, next)| {
        after < stay.until
            && (after.0.saturating_add(1) != stay.until.0 || *next != Some(stay.until))
    });
    let (mut joined_at, until) = match (unread, member) {
        (Some((stay, _)), _) => (stay.joined_at, Some(stay.until)),
        (None, Some(entry)) => (entry.joined_at, None),
        (None, None) => return Err(BrokerError::not_found()),
    };
    // The same between two that are kept as one.
    let next = Seq(after.0.saturating_add(1));
    if joined_at < next && until.is_some_and(|until| next < until) {
        let commit = crate::endpoint_state::commit_at(primary, space, next).await?;
        if commit.is_some_and(|commit| commit.removes.contains(&slot)) {
            joined_at = next;
        }
    }
    Ok(Recipient {
        slot,
        device: caller.device,
        principal: caller.principal,
        joined_at,
        until,
    })
}

/// Start (or find) the actor of `space`.
pub(crate) fn handle<P, J>(shared: &Arc<Shared<P, J>>, space: SpaceId) -> SpaceHandle
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut spaces = shared.spaces.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(handle) = spaces.get(&space)
        && !handle.is_closed()
    {
        return handle.clone();
    }
    let (tx, rx) = mpsc::channel(shared.limits.space_mailbox);
    let lease_lost = Arc::new(tokio::sync::Notify::new());
    let (publish, roster) = tokio::sync::watch::channel(Arc::default());
    let handle = SpaceHandle {
        roster,
        tx,
        lease_lost: lease_lost.clone(),
        evaluation: Default::default(),
    };
    spaces.insert(space, handle.clone());
    let shared_task = shared.clone();
    shared.tracker.spawn(async move {
        let cancel = shared_task.cancel.clone();
        tokio::select! {
            () = run(shared_task.clone(), space, rx, lease_lost, publish) => {}
            () = cancel.cancelled() => {}
        }
        let mut spaces = shared_task.spaces.lock().unwrap_or_else(|e| e.into_inner());
        if spaces.get(&space).is_some_and(SpaceHandle::is_closed) {
            spaces.remove(&space);
        }
    });
    handle
}

/// How long an actor with no subscribers and no requests stays up.
const IDLE: std::time::Duration = std::time::Duration::from_secs(300);
/// How long the actor of an identifier that names no space stays up: a probe keeps nothing
/// alive (§13.9).
const PHANTOM_IDLE: std::time::Duration = std::time::Duration::from_secs(1);

async fn run<P, J>(
    shared: Arc<Shared<P, J>>,
    space: SpaceId,
    mut rx: mpsc::Receiver<Command>,
    lease_lost: Arc<tokio::sync::Notify>,
    publish: tokio::sync::watch::Sender<Arc<Roster>>,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut actor = match Actor::load(shared.clone(), space, publish).await {
        Ok(actor) => actor,
        Err(error) => {
            // The space could not be loaded: answer what is queued, then stop.
            rx.close();
            while let Some(command) = rx.recv().await {
                if matches!(command, Command::RetentionTick) {
                    retention::retry(&shared, space, &error);
                }
                refuse(command, error.clone());
            }
            return;
        }
    };
    // Only a loaded actor takes ownership of its dormant wake. A member request that
    // fails to load must leave the registered deadline available to the worker (§8.1).
    shared
        .retention_deadlines
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&space);
    shared.retention_changed.notify_one();
    let mut pending = None;
    if actor.exists() {
        actor.maintain_retention().await;
    }
    let period = std::time::Duration::from_secs(1);
    let mut retention = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    retention.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_request = tokio::time::Instant::now();
    loop {
        let idle = if actor.exists() && rtk_env::failpoint!("broker.short_idle").is_ok() {
            IDLE
        } else {
            PHANTOM_IDLE
        };
        let command = match pending.take() {
            Some(command) => Some(command),
            None => tokio::select! {
                () = lease_lost.notified() => Some(Command::LeaseLost),
                command = rx.recv() => command,
                _ = retention.tick(), if actor.exists() => Some(Command::RetentionTick),
                () = tokio::time::sleep_until(last_request + idle), if actor.idle() => None,
            },
        };
        let Some(command) = command else { break };
        if let Some(archive) = shared.archive_for(space) {
            let inner = match &command {
                Command::Session { command, .. } => command.as_ref(),
                other => other,
            };
            let allowed = match inner {
                Command::Burn { target, .. } => target.seq <= archive.through,
                Command::ReadClaim { message, .. } => message.seq <= archive.through,
                // The archive holds no message beyond its end, and neither
                // takes a position. The sweep settles its journal first.
                Command::FileRead { .. }
                | Command::FileKey { .. }
                | Command::SettleFiles { .. } => true,
                Command::Rights { .. }
                | Command::Observe { .. }
                | Command::RetentionTick
                | Command::LeaseLost => true,
                _ => false,
            };
            if !allowed {
                refuse(command, BrokerError::refused(Outcome::Fenced));
                continue;
            }
        }
        if !matches!(command, Command::RetentionTick) {
            last_request = tokio::time::Instant::now();
        }
        // Group concurrent handoffs under one fence and one durable primary commit.
        // A non-delivery command is an ordering barrier, especially a burn.
        if let Command::Deliver {
            recipient,
            seqs,
            reply,
        } = command
        {
            // A waiting session can yield a contended slot and replay
            // from its cursor. Skip abandoned work before admission.
            if reply.is_closed() {
                continue;
            }
            let mut requests: Vec<_> = seqs.into_iter().map(|seq| (recipient, seq)).collect();
            let mut replies = vec![(requests.len(), reply)];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(2);
            // A lone decision has no batching wait. Once concurrent work is already queued,
            // allow its other recipients the remaining bounded window to join the commit.
            while requests.len() < shared.limits.space_mailbox {
                let next = if replies.len() == 1 {
                    rx.try_recv().ok()
                } else {
                    tokio::time::timeout_at(deadline, rx.recv())
                        .await
                        .ok()
                        .flatten()
                };
                match next {
                    Some(Command::Deliver {
                        recipient,
                        seqs,
                        reply,
                    }) => {
                        if !reply.is_closed() {
                            replies.push((seqs.len(), reply));
                            requests.extend(seqs.into_iter().map(|seq| (recipient, seq)));
                        }
                    }
                    Some(command) => {
                        pending = Some(command);
                        break;
                    }
                    _ => break,
                }
            }
            let result = actor.deliver_batch(&requests).await;
            let result = actor.fenced(result).await;
            match result {
                Ok(results) => {
                    let mut results = results.into_iter();
                    for (len, reply) in replies {
                        let _ = reply.send(Ok(results.by_ref().take(len).collect()));
                    }
                }
                Err(error) => {
                    for (_, reply) in replies {
                        let _ = reply.send(Err(error.clone()));
                    }
                }
            }
            if actor.deposed {
                break;
            }
            continue;
        }
        match command {
            Command::Session {
                closer,
                expires,
                command,
            } => {
                if let Some(reason) = crate::session::ended(&closer, expires, shared.now()) {
                    refuse(*command, BrokerError::refused(reason));
                    continue;
                }
                // The actor owns admitted work through durable commit, fan-out and wakes.
                // A caller disappearing may discard its response, never the operation.
                actor.command_session = Some((closer, expires));
                actor.handle(*command).await;
                actor.command_session = None;
            }
            command => actor.handle(command).await,
        }
        if actor.deposed {
            break;
        }
    }
    rx.close();
    let deposed = actor.deposed;
    rtk_env::failpoints::rendezvous("broker.actor_retiring").await;
    actor.stop().await;
    let mut leftovers: Vec<_> = pending.into_iter().collect();
    while let Some(command) = rx.recv().await {
        leftovers.push(command);
    }
    if deposed {
        for command in leftovers {
            refuse(command, BrokerError::refused(Outcome::Fenced));
        }
    } else if !leftovers.is_empty() {
        // Requests that raced an idle stop go to the space's next actor, which reloads it.
        let next = handle(&shared, space);
        for command in leftovers {
            next.submit_wait(command).await;
        }
    }
}

fn refuse(command: Command, error: BrokerError) {
    match command {
        Command::ForceClose { reply, .. } => drop(reply.send(Err(error))),
        Command::Floor { reply, .. } => drop(reply.send(Err(error))),
        Command::Quorum { reply, .. } => drop(reply.send(Err(error))),
        Command::RetentionTick => {}
        Command::SettleFiles { reply } => drop(reply.send(Err(error))),
        Command::Observe { reply, .. } => drop(reply.send(Err(error))),
        Command::BudgetSettle { reply, .. } => drop(reply.send(Err(error))),
        Command::Deliver { reply, .. } => drop(reply.send(Err(error))),
        Command::MemberTransport { reply, .. } => drop(reply.send(Err(error))),
        Command::ReadClaim { reply, .. } => drop(reply.send(Err(error))),
        Command::DeliveryState { reply, .. } => drop(reply.send(Err(error))),
        Command::Session { command, .. } => refuse(*command, error),
        Command::IdentityMembership { reply, .. } => drop(reply.send(Err(error))),
        Command::Create { reply, .. } => drop(reply.send(Err(error))),
        Command::Send { reply, .. } => drop(reply.send(Err(error))),
        Command::Commit { reply, .. } => drop(reply.send(Err(error))),
        Command::Reading { reply, .. } => drop(reply.send(Err(error))),
        Command::ModeratePost { reply, .. } => drop(reply.send(Err(error))),
        Command::Exists { reply } => drop(reply.send(Err(error))),
        Command::Subscribe { reply, .. } => drop(reply.send(Err(error))),
        Command::Member { reply, .. } => drop(reply.send(Err(error))),
        Command::GrantFence { reply, .. } => drop(reply.send(Err(error))),
        Command::CurrentPolicy { reply, .. } => drop(reply.send(Err(error))),
        Command::FileRead { reply, .. } => drop(reply.send(Err(error))),
        Command::FileKey { reply, .. } => drop(reply.send(Err(error))),
        Command::Rights { reply, .. } => drop(reply.send(Err(error))),
        Command::Receipts { reply, .. } | Command::Denied { reply, .. } => {
            drop(reply.send(Err(error)));
        }
        Command::Reports { reply, .. } => drop(reply.send(Err(error))),
        Command::Policy { reply, .. }
        | Command::Burn { reply, .. }
        | Command::Authority { reply, .. } => drop(reply.send(Err(error))),
        Command::SecretRevocation { reply, .. } => drop(reply.send(Err(error))),
        Command::JoinRequest { reply, .. } => drop(reply.send(Err(error))),
        Command::Compact { reply, .. } => drop(reply.send(Err(error))),
        Command::Readmitters { reply, .. } => drop(reply.send(Err(error))),
        Command::Leave { reply, .. } => drop(reply.send(Err(error))),
        #[cfg(feature = "gateway-links")]
        Command::OpenJoinExchange { reply, .. } => drop(reply.send(Err(error))),
        Command::JoinCard { reply } => drop(reply.send(Err(error))),
        Command::BridgeHandoff { reply, .. } => drop(reply.send(Err(error))),
        Command::BridgeHandoffs { reply, .. } => drop(reply.send(Err(error))),
        Command::Evidence { reply, .. } => drop(reply.send(Err(error))),
        Command::Repair | Command::LeaseLost => {}
    }
}

/// A request's ancestry record, kept so children can be checked against it (§6.4).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct RequestRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    submitted_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_parent: Option<RequestId>,
    digest: AncestryDigest,
    hop_count: u32,
    effect_class: Option<EffectClass>,
    requester: DeviceId,
    principal: PrincipalId,
    appointment: Option<[u8; 32]>,
    first_child: Option<RequestId>,
    sibling: Option<RequestId>,
}

/// A replayed close or settlement must match its assigned slot. Preserve
/// progress from the other journal and the primary's own wake checkpoint.
pub(crate) fn merge_replay_state(
    current: SpaceState,
    mut restored: SpaceState,
    seq: Seq,
) -> rtk_store::StoreResult<Vec<u8>> {
    if seq.0.checked_add(1) != Some(restored.next_seq.0) {
        return Err(rtk_store::StoreError::EvidenceGap);
    }
    restored.gap = current.gap;
    restored.spend_after = restored.spend_after.max(current.spend_after);
    restored.next_seq = match current.gap {
        Some(_) => current.next_seq,
        None => restored.next_seq.max(current.next_seq),
    };
    restored.epoch = restored.epoch.max(current.epoch);
    restored.roster_version = restored.roster_version.max(current.roster_version);
    restored.retention_revision = restored.retention_revision.max(current.retention_revision);
    restored.pending_floor = match restored.policy_generation.cmp(&current.policy_generation) {
        std::cmp::Ordering::Less => current.pending_floor,
        std::cmp::Ordering::Equal => restored.pending_floor.max(current.pending_floor),
        std::cmp::Ordering::Greater => restored.pending_floor,
    };
    restored.policy_generation = restored.policy_generation.max(current.policy_generation);
    restored.noticed_through = restored.noticed_through.max(current.noticed_through);

    restored.last_at = restored.last_at.max(current.last_at);
    restored.wake_seq = current.wake_seq;
    restored.controls = restored.controls.max(current.controls);
    restored.approval_revocation = restored
        .approval_revocation
        .max(current.approval_revocation);
    let latest = |changes: &AuthorityChanges| changes.last.0;
    restored.changes = [restored.changes, current.changes]
        .into_iter()
        .flatten()
        .max_by_key(latest);
    crate::journal::store_encode(&restored)
}

/// Put a burn's notice back where it was sequenced, as [`SpaceActor::sequence_notices`] did.
pub(crate) async fn replay_notice(
    tx: &mut impl rtk_store::ApplyTxn,
    generation: Generation,
    dedup_key: rtk_proto::DedupKey,
    seq: Seq,
    notice: NoticeRecord,
) -> rtk_store::StoreResult<()> {
    use crate::journal::{store_encode, store_invalid};
    let Scope::Space(space) = tx.head().scope else {
        return Err(rtk_store::StoreError::EvidenceGap);
    };
    let roster: Roster = tx
        .get_sequenced(StateTable::Registers, roster_key())
        .await?
        .map(|bytes| rtk_codec::from_slice(&bytes))
        .transpose()
        .map_err(store_invalid)?
        .unwrap_or_default();
    let record = LogRecord::Notice(notice);
    let recipients = waiting(&record, seq, roster_recipients(&roster, None));
    tx.apply_sequenced(
        rtk_store::SequencedItem {
            space,
            seq,
            generation,
            dedup_key,
            ciphertext: record.encode().map_err(store_invalid)?,
        },
        recipients,
        Vec::new(),
    )
    .await?;
    if let LogRecord::Notice(NoticeRecord {
        notice: Notice::Burn(burn),
        ..
    }) = &record
    {
        let at = crate::compact::notice_key(burn.seq);
        tx.put_sequenced(StateTable::Registers, at, store_encode(&seq)?)
            .await?;
    }
    tx.put_sequenced(StateTable::Registers, grant_head_key(), store_encode(&seq)?)
        .await
}

fn roster_recipients(roster: &Roster, except: Option<DeviceId>) -> impl Iterator<Item = Recipient> {
    roster
        .members
        .iter()
        .filter(move |(device, _)| Some(**device) != except)
        .map(|(device, entry)| Recipient {
            slot: *device,
            device: entry.certificate.statement.device,
            principal: entry.principal,
            joined_at: entry.joined_at,
            until: None,
        })
}

/// Which of `recipients` get a queue pointer for `record`.
fn waiting(
    record: &LogRecord,
    seq: Seq,
    recipients: impl Iterator<Item = Recipient>,
) -> Vec<DeviceId> {
    recipients
        .filter(|recipient| {
            !matches!(
                crate::wire::classify(record, seq, *recipient),
                crate::wire::ViewClass::Skip | crate::wire::ViewClass::Header
            )
        })
        .map(|recipient| recipient.slot)
        .collect()
}

enum Accepting<'a> {
    Preview,
    Message(&'a rtk_proto::PublicHeader),
    Membership(&'a MembershipCommit, bool),
}

/// One entry per checked device.
type EnrollmentChecks = BTreeMap<(PrincipalId, DeviceId), Standing>;

/// Inputs from the same acquisition of the fence used for acceptance.
struct AcceptanceFence<T> {
    txn: T,
    state: SpaceState,
    prior: Option<Acceptance>,
    enrollment: EnrollmentChecks,
    now: Timestamp,
}

#[derive(Default)]
struct ClaimChange {
    closed: bool,
    exhaustion: Option<(DeviceId, rtk_proto::Denial)>,
    closed_external: Option<RequestId>,
}

/// Both kinds block new leases. Only a shared cancellation can turn a
/// subsequent decline into evidence of operational closure (§6.5, §14.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum CancellationEvidence {
    FenceOnly,
    Shared,
}

/// A request's claim state under the space's fence (§14.2).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ClaimRecord {
    last_generation: Generation,
    claim: Option<Claim>,
    declined: BTreeSet<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancellation: Option<CancellationEvidence>,
    closed_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct JoinPending {
    requester: PrincipalId,
    /// The device that asks. One person's second device may ask the first to let it in, so who
    /// speaks in the exchange, and to whom, goes by device.
    #[serde(default)]
    requester_device: Option<DeviceId>,
    approver: Option<PrincipalId>,
    /// The device that approved: it alone holds the invitation, so it alone answers the offer.
    #[serde(default)]
    approver_device: Option<DeviceId>,
    expires: Timestamp,
    phase: JoinPhase,
    /// Handoffs are retained until expiry so a requester can reconnect after receiving a reply.
    responses: BTreeMap<DeviceId, Vec<u8>>,
    #[serde(default)]
    handoffs: BTreeMap<DeviceId, (PrincipalId, Vec<u8>)>,
    #[serde(default)]
    sealed: Vec<u8>,
    /// Whether a member device asks to be readmitted (§4.6), rather than a stranger to join.
    #[serde(default)]
    readmission: bool,
}

impl JoinPending {
    fn asked_by(&self, caller: &Caller) -> bool {
        self.requester == caller.principal && self.requester_device == Some(caller.device)
    }
    fn approved_by(&self, caller: &Caller) -> bool {
        self.approver == Some(caller.principal) && self.approver_device == Some(caller.device)
    }
}

/// How long a join-consent is good for (§4.3): an Add under one can come that much later than the
/// answer that carried it.
const CONSENT: DurationMs = DurationMs::from_hours(1);

/// A member device's open request to be readmitted (§4.6).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Readmission {
    /// Until when its old leaf may be replaced on it.
    until: Timestamp,
    /// The one request it has open here.
    request: RequestId,
}

/// A member device's own request to be taken out of the space (§12.4).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Leaving {
    /// Where the stay it ends began: it says nothing about a later one.
    joined_at: Seq,
}

/// §9.1. The sequencer fence protects both the log and its sender heads. Older
/// spaces have no heads. Walk them once, backwards so a burn supplies its signed
/// header before we reach the erased row. Only the final header and count matter
/// for each sender, since each header already commits to its predecessor.
async fn rebuild_heads(tx: &mut impl SequencedTxn, next: Seq) -> BrokerResult<()> {
    let mut erased = BTreeMap::new();
    let mut senders = BTreeMap::new();
    for n in (1..next.0).rev() {
        let (slot, header) = match tx.ciphertext(Seq(n)).await? {
            Some(bytes) => match LogRecord::decode(&bytes)? {
                LogRecord::Message(m) => (m.sender_slot, m.header),
                LogRecord::Commit(c) => (c.sender_slot, c.header),
                LogRecord::Notice(notice) => {
                    if let Some(proof) = notice.burn_proof {
                        let tombstone = proof.0.statement;
                        erased.insert(tombstone.seq, tombstone.signed_header);
                    }
                    continue;
                }
            },
            None => {
                let header = erased
                    .remove(&Seq(n))
                    .ok_or(BrokerError::Failed("missing sender history"))?;
                let sender = tx
                    .get(StateTable::Registers, crate::delivery_outcome::key(Seq(n)))
                    .await?
                    .map(|bytes| decode::<crate::delivery_outcome::DeliveryHistory>(&bytes))
                    .transpose()?
                    .and_then(|history| history.claim.map(|(slot, _)| slot));
                (sender, header)
            }
        };
        let entry = senders
            .entry(slot.unwrap_or(header.statement.sender_device))
            .or_insert((0u64, header));
        entry.0 += 1;
    }
    for (sender, (position, header)) in senders {
        let link = header.statement.prev_link.next(position, &header)?;
        tx.put(
            StateTable::Registers,
            state_key("sender-head", sender.as_bytes()),
            encode(&(position, link))?,
        )
        .await?;
    }
    Ok(())
}

async fn advance_sender(
    tx: &mut impl SequencedTxn,
    next: Seq,
    header: &rtk_proto::SignedHeader,
    slot: DeviceId,
) -> BrokerResult<rtk_proto::ChainLink> {
    let key = state_key("sender-head", slot.as_bytes());
    let mut stored = tx.get(StateTable::Registers, key).await?;
    if stored.is_none() {
        let ready = state_key("sender-heads-ready", &[]);
        if tx.get(StateTable::Registers, ready).await?.is_none() {
            rebuild_heads(tx, next).await?;
            tx.put(StateTable::Registers, ready, encode(&true)?).await?;
            stored = tx.get(StateTable::Registers, key).await?;
        }
    }
    let next = next_sender(stored, header)?;
    let (_, link) = decode::<(u64, rtk_proto::ChainLink)>(&next)?;
    tx.put(StateTable::Registers, key, next).await?;
    Ok(link)
}

pub(crate) fn next_sender(
    stored: Option<Vec<u8>>,
    header: &rtk_proto::SignedHeader,
) -> BrokerResult<Vec<u8>> {
    let (position, link) = match stored {
        Some(bytes) => decode::<(u64, rtk_proto::ChainLink)>(&bytes)?,
        None => (0, rtk_proto::ChainLink::GENESIS),
    };
    if header.statement.prev_link != link {
        return Err(BrokerError::refused(Outcome::HeaderMismatch));
    }
    let position = position
        .checked_add(1)
        .ok_or(BrokerError::Failed("sender position overflow"))?;
    let link = link.next(position, header)?;
    encode(&(position, link))
}

/// The place of a space's creator in it.
fn creator_entry(caller: &Caller) -> RosterEntry {
    RosterEntry {
        principal: caller.principal,
        certificate: caller.certificate.clone(),
        joined_at: Seq(0),
        rotated_from: None,
        consent: None,
        journal_admission: None,
        guest: None,
    }
}

/// One bridge attachment's admission handoff, kept until it lapses (PRD §17.6, §4.3).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct BridgeHandoffState {
    registrant: PrincipalId,
    bridge: PrincipalId,
    invitation: Vec<u8>,
    offer: Option<Vec<u8>>,
    welcome: Option<Vec<u8>>,
    expires: Timestamp,
}
fn bridge_handoff_key(registration: rtk_types::RegistrationId) -> rtk_proto::DedupKey {
    state_key("bridge-handoff", registration.as_bytes())
}
fn bridge_handoff_index_key() -> rtk_proto::DedupKey {
    state_key("bridge-handoff-index", &[])
}
/// At most this many handoffs wait in one space.
const BRIDGE_HANDOFF_LIMIT: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum JoinPhase {
    AwaitApproval,
    AwaitOffer,
    AwaitWelcome,
    Complete,
    Declined,
}

pub(crate) fn roster_key() -> rtk_proto::DedupKey {
    state_key("roster", &[])
}

// Separate from the ancestry row so pre-upgrade requests still decode.
fn pool_key(request: RequestId) -> rtk_proto::DedupKey {
    state_key("claim-pool", request.as_bytes())
}

fn request_key(request: RequestId) -> rtk_proto::DedupKey {
    state_key("request", request.as_bytes())
}

fn claim_key(request: RequestId) -> rtk_proto::DedupKey {
    state_key("claim", request.as_bytes())
}

/// A confirmed old action ends its claim in both projections. Replay
/// must not reopen a lease or move an earlier closing time.
pub(crate) async fn close_retired_claim<T: rtk_store::ApplyTxn>(
    tx: &mut T,
    record: &rtk_proto::ReconciliationRecord,
) -> rtk_store::StoreResult<()> {
    let id = record.request_id;
    let key = claim_key(id);
    if let Some(bytes) = tx.get_sequenced(StateTable::Registers, key).await? {
        let mut held: ClaimRecord =
            rtk_codec::from_slice(&bytes).map_err(crate::journal::store_invalid)?;
        held.claim = None;
        held.closed_at.get_or_insert(record.time);
        tx.put_sequenced(
            StateTable::Registers,
            key,
            crate::journal::store_encode(&held)?,
        )
        .await?;
    }
    if let Some(mut held) = tx.claim(id).await? {
        held.closed_at.get_or_insert(record.time);
        tx.put_claim(held).await?;
    }
    Ok(())
}

/// Written atomically with a holder's removal. A card signed again with the
/// same admission key cannot reopen intake (§13.9).
pub(crate) fn withdrawn_key() -> rtk_proto::DedupKey {
    state_key("withdrawn-admission-key", &[])
}

pub(crate) fn suspended(policy: &SpacePolicy, withdrawn: Option<Vec<u8>>) -> BrokerResult<bool> {
    let Some(bytes) = withdrawn else {
        return Ok(false);
    };
    let old: rtk_crypto::X25519Public = decode(&bytes)?;
    Ok(policy
        .card
        .as_ref()
        .and_then(|card| card.statement.admission_key.as_ref())
        .is_none_or(|current| *current == old))
}

pub(crate) async fn admission_suspended(
    primary: &impl PrimaryStore,
    space: SpaceId,
    policy: &SpacePolicy,
) -> BrokerResult<bool> {
    suspended(policy, primary.read_register(space, withdrawn_key()).await?)
}

fn join_pending_key(request: RequestId) -> rtk_proto::DedupKey {
    state_key("join-pending", request.as_bytes())
}

/// `device`'s open request to be readmitted (§4.6).
pub(crate) fn readmission_key(device: DeviceId) -> rtk_proto::DedupKey {
    state_key("readmission", device.as_bytes())
}

/// `device`'s request to be taken out of the space (§12.4).
pub(crate) fn leaving_key(device: DeviceId) -> rtk_proto::DedupKey {
    state_key("leaving", device.as_bytes())
}

/// How long a device's request to be readmitted lets a member replace its old leaf: as long as the
/// consent it signs with the request stands.
const READMISSION_WINDOW: DurationMs = DurationMs::from_hours(1);

fn join_pending_index_key() -> rtk_proto::DedupKey {
    state_key("join-pending-index", &[])
}

fn wake_history_key() -> rtk_proto::DedupKey {
    state_key("wake-history-v1", &[])
}

pub(crate) fn grant_head_key() -> rtk_proto::DedupKey {
    state_key("grant-authority-head", &[])
}

/// The sequencer machine names its holder as a device ID; the broker's holder is its broker ID.
fn holder_device(lease: SequencerLease) -> DeviceId {
    let bytes = lease.holder.as_bytes();
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[..16]);
    DeviceId::from_bytes(id)
}

// The sequencing fence admits one writer at a time. All targets of a send see the same tentative state,
// but only a committed message can cover a later wake (§11.5).
struct PendingWakes {
    budgets: WakeBudgetLedger,
    coalescer: WakeCoalescer,
    cycles: WakeCycleDetector,
    records: Vec<rtk_env::TraceRecord>,
}

struct Actor<P, J> {
    command_session: Option<(Arc<crate::hub::Closer>, Timestamp)>,
    shared: Arc<Shared<P, J>>,
    space: SpaceId,
    lease: Option<SpaceLease<P, J>>,
    state: SpaceState,
    roster: Arc<Roster>,
    snapshots: tokio::sync::watch::Sender<Arc<Roster>>,
    policy: SpacePolicy,
    floor: Option<rtk_delivery::FloorControl>,
    backlog: VecDeque<StoredAcceptance>,
    drained: Arc<AtomicUsize>,
    consumed: usize,
    fanout: mpsc::Sender<Fanout>,
    subscribers: BTreeMap<SessionId, std::sync::Weak<Subscriber>>,
    budgets: WakeBudgetLedger,
    coalescer: WakeCoalescer,
    cycles: WakeCycleDetector,
    // Separate from self.state: authority reloads can advance that without
    // replacing these three cached machines.
    cached_wake_seq: Option<Seq>,
    wake_trace_started: bool,
    unresolved: Option<(rtk_proto::DedupKey, Acceptance, PendingWakes)>,
    deposed: bool,
    /// The burns decided here, which no queued frame of a burned item gets past.
    burns: Arc<crate::hub::Burns>,
    /// Retry an unsequenced authority notice even without a deletion deadline.
    notices_pending: bool,
    /// The lease is new here: the broker before may have journaled a decision and stopped
    /// before its notice was sequenced.
    taken_over: bool,
    /// Decisions with a notice, committed since the last publication. The notices take the next positions.
    unpublished: u64,
    /// Where the controls behind the policy's signed grants start, as far as that was looked for.
    after_grants: Option<AfterGrants>,
    retention_next: Option<Timestamp>,
    retention_policy: Option<(Generation, rtk_types::RetentionClass)>,
    /// Set once a signed close statement is sequenced (§8.4).
    closure: Option<Closure>,
}

impl<P, J> Actor<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn restore_wakes(
        shared: &Shared<P, J>,
        space: SpaceId,
        history: rtk_wake::WakeHistory,
    ) -> (WakeBudgetLedger, WakeCoalescer, WakeCycleDetector, bool) {
        let input = crate::wake_trace::Start::new(space, &shared.limits, history);
        let sink = shared.trace.get();
        if let Some(sink) = sink {
            input.record(sink.as_ref(), shared.now());
        }
        let (budgets, coalescer, cycles) = input.restore();
        (budgets, coalescer, cycles, sink.is_some())
    }

    /// Load a space: its policy from the applied authority journal, its roster and state under
    /// its fence. A space without a policy does not exist; it may still be created.
    async fn load(
        shared: Arc<Shared<P, J>>,
        space: SpaceId,
        snapshots: tokio::sync::watch::Sender<Arc<Roster>>,
    ) -> BrokerResult<Self> {
        let archive = shared.archive_for(space).is_some();
        if shared.elsewhere(space) {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        if shared
            .journals
            .primary
            .read_register(space, crate::succession::switch::cut_key())
            .await?
            .is_some()
            != archive
            || (!shared.appointed.contains(&space)
                && shared
                    .journals
                    .primary
                    .read_register(space, crate::succession::switch::origin_key())
                    .await?
                    .is_some())
        {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        let policy = shared
            .journals
            .authority_state(Scope::Space(space), policy_key())
            .await?
            .map(|bytes| decode::<SpacePolicy>(&bytes))
            .transpose()?;
        // A journal outage normally still allows cursor reads. It cannot open a
        // pending installation or bring back a retired holder on that path.
        if policy.is_some() && shared.journals.mode() != crate::journal::ServingMode::Serving {
            let primary = &shared.journals.primary;
            if primary
                .read_register(space, rtk_store::pending_transfer())
                .await?
                .is_some()
                || primary
                    .read_register(space, rtk_store::designated_broker())
                    .await?
                    .is_some_and(|id| {
                        // By an older key until the first start with the stores whole.
                        !<[u8; 32]>::try_from(id.as_slice()).is_ok_and(|id| {
                            shared.keys.is_own_id(&rtk_proto::BrokerId::from_bytes(id))
                        })
                    })
            {
                return Err(BrokerError::refused(Outcome::Fenced));
            }
        }
        let (state, roster, history) = if policy.is_some() {
            let mut tx = shared
                .journals
                .primary
                .begin_apply(JournalKind::Authority, Scope::Space(space), None)
                .await?;
            let state = rtk_store::ApplyTxn::get_sequenced(
                &mut tx,
                StateTable::Registers,
                space_state_key(),
            )
            .await?
            .map(|bytes| decode::<SpaceState>(&bytes))
            .transpose()?;
            let roster =
                rtk_store::ApplyTxn::get_sequenced(&mut tx, StateTable::Registers, roster_key())
                    .await?
                    .map(|bytes| decode::<Roster>(&bytes))
                    .transpose()?;
            let history = rtk_store::ApplyTxn::get_sequenced(
                &mut tx,
                StateTable::Registers,
                wake_history_key(),
            )
            .await?
            .map(|bytes| decode::<rtk_wake::WakeHistory>(&bytes))
            .transpose()?;
            drop(tx);
            let state = state.unwrap_or_default();
            if state.wake_seq.is_some() && history.is_none() {
                return Err(BrokerError::Failed("missing wake checkpoint"));
            }
            (
                state,
                roster.unwrap_or_default(),
                history.unwrap_or_default(),
            )
        } else {
            (
                SpaceState::default(),
                Roster::default(),
                rtk_wake::WakeHistory::default(),
            )
        };
        let limits = shared.limits;
        let retention_next = retention::stored_deadline(&shared, space).await?;
        let retention_policy = shared
            .journals
            .authority_state(Scope::Space(space), crate::retention_policy::key())
            .await?
            .map(|bytes| decode::<(Generation, rtk_types::RetentionClass)>(&bytes))
            .transpose()?;
        let (fanout, fanout_rx) = mpsc::channel(limits.space_queue_limit.saturating_add(16));
        let drained = Arc::new(AtomicUsize::new(0));
        shared.tracker.spawn(fanout_task(
            shared.clone(),
            space,
            fanout_rx,
            drained.clone(),
        ));
        let (budgets, coalescer, cycles, wake_trace_started) =
            Self::restore_wakes(&shared, space, history);
        let roster = Arc::new(roster);
        snapshots.send_replace(roster.clone());
        let mut actor = Self {
            snapshots,
            command_session: None,
            space,
            lease: None,
            state,
            roster,
            policy: policy
                .unwrap_or_else(|| SpacePolicy::new_private(PrincipalId::from_bytes([0; 16]))),
            floor: shared
                .journals
                .authority_state(Scope::Space(space), crate::floor::state_key())
                .await?
                .map(|bytes| decode(&bytes))
                .transpose()?
                .flatten(),
            backlog: VecDeque::new(),
            drained,
            consumed: 0,
            fanout,
            subscribers: BTreeMap::new(),
            budgets,
            coalescer,
            cycles,
            cached_wake_seq: state.wake_seq,
            wake_trace_started,
            unresolved: None,
            deposed: false,
            burns: Arc::default(),
            notices_pending: false,
            taken_over: false,
            unpublished: 0,
            after_grants: None,
            retention_next,
            retention_policy,
            closure: crate::closure::load(&shared.journals.primary, space).await?,
            shared,
        };
        if actor.exists() && actor.shared.journals.mode() != crate::journal::ServingMode::FailClosed
        {
            // Repair: sequence any notice a crash left unsequenced, and count queues.
            match actor.writable().await {
                Err(error) => {
                    actor.notices_pending = actor.state.gap.is_none();
                    note!(
                        Warn,
                        Step::Broker,
                        "space loaded read-only",
                        space,
                        outcome = rtk_types::HasOutcome::outcome(&error),
                        development_detail = rtk_env::log::causes(&error)
                    );
                }
                Ok(lease) => {
                    // Legacy reconstruction read pages without a writer. A concurrent
                    // publication or send owns any register it installed meanwhile.
                    let mut tx = actor.begin(lease).await?;
                    let key = crate::retention_policy::deadline_key();
                    if let Some(bytes) = tx.get(StateTable::Registers, key).await? {
                        actor.retention_next = decode(&bytes)?;
                        drop(tx);
                    } else {
                        let version = actor.state.retention_version();
                        if actor.sync(&mut tx).await?.retention_version() != version {
                            actor.retention_next = Some(Timestamp::UNIX_EPOCH);
                        }
                        tx.put(StateTable::Registers, key, encode(&actor.retention_next)?)
                            .await?;
                        tx.commit().await?;
                    }
                    actor.publish_committed().await;
                }
            }
        }
        if actor.policy.visibility == Discoverability::Listed {
            actor.list();
        }
        Ok(actor)
    }

    /// Bring the directory in line with the space: its card while it is Listed and open (§13.1).
    fn list(&self) {
        if self.shared.archive_for(self.space).is_some() {
            return;
        }
        self.shared.directory.set(
            rtk_proto::CardSubject::Space(self.space),
            (self.policy.visibility == Discoverability::Listed && self.closure.is_none())
                .then(|| self.policy.card.clone())
                .flatten(),
        );
    }

    /// A closed space takes nothing new (§8.4).
    fn require_open(&self) -> BrokerResult<()> {
        match self.closure {
            None => Ok(()),
            Some(_) => Err(BrokerError::refused(Outcome::PolicyDenied)),
        }
    }

    fn exists(&self) -> bool {
        self.state.policy_generation != Generation(0)
    }

    /// Repair the space's authority scope and reload what derives from it: the policy, the
    /// space state and roster, the notices of what was applied, and the directory entry.
    async fn refresh(&mut self) -> BrokerResult<()> {
        let shared = self.shared.clone();
        let scope = Scope::Space(self.space);
        shared.journals.repair(scope).await?;
        // Keep the policy and the envelope it versions in the same snapshot.
        // Otherwise sync could see a current generation and keep an old envelope.
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        self.retention_next = rtk_store::ApplyTxn::get_sequenced(
            &mut tx,
            StateTable::Registers,
            crate::retention_policy::deadline_key(),
        )
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or(Some(Timestamp::UNIX_EPOCH));
        self.retention_policy = rtk_store::ApplyTxn::get(&mut tx, crate::retention_policy::key())
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        if let Some(bytes) = rtk_store::ApplyTxn::get(&mut tx, policy_key()).await? {
            self.policy = decode(&bytes)?;
        }
        self.floor = rtk_store::ApplyTxn::get(&mut tx, crate::floor::state_key())
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?
            .flatten();
        self.closure = rtk_store::ApplyTxn::get_sequenced(
            &mut tx,
            StateTable::Registers,
            crate::closure::key(),
        )
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?;
        if let Some(bytes) =
            rtk_store::ApplyTxn::get_sequenced(&mut tx, StateTable::Registers, space_state_key())
                .await?
        {
            self.state = decode(&bytes)?;
        }
        if let Some(bytes) =
            rtk_store::ApplyTxn::get_sequenced(&mut tx, StateTable::Registers, roster_key()).await?
        {
            self.install_roster(decode(&bytes)?);
        }
        drop(tx);
        self.list();
        if self.exists() {
            self.publish_notices().await?;
        }
        Ok(())
    }

    fn idle(&self) -> bool {
        !self.subscribers.values().any(|s| s.strong_count() != 0)
    }

    async fn stop(&mut self) {
        if self.deposed {
            // The successor has a different fan-out. A session cannot keep
            // claiming to follow this space after its sequencer is gone.
            for subscriber in self
                .subscribers
                .values()
                .filter_map(std::sync::Weak::upgrade)
            {
                subscriber.closer.close(Outcome::Fenced);
            }
            self.shared
                .retention_deadlines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.space);
            self.shared
                .retention_retry_delay
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.space);
            self.shared.retention_changed.notify_one();
        } else if self.exists()
            && let Some(at) = self
                .notices_pending
                .then_some(Timestamp::UNIX_EPOCH)
                .or(self.retention_next)
        {
            let retries = self
                .shared
                .retention_retry_delay
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.shared
                .retention_deadlines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(self.space)
                .and_modify(|old| {
                    if !retries.contains_key(&self.space) {
                        *old = (*old).min(at);
                    }
                })
                .or_insert(at);
            drop(retries);
            self.shared.retention_changed.notify_one();
        }
        self.lease = None;
    }

    fn now(&self) -> Timestamp {
        self.state.time(self.shared.now())
    }

    async fn observe(
        &mut self,
        at: Timestamp,
        custody: Option<(Reader, Seq)>,
        witnessed: Option<Seq>,
    ) -> BrokerResult<Observed> {
        let lease = self.fence().await?;
        self.settle_takeover().await?;
        let mut tx = self.begin(lease).await?;
        let mut state = self.sync(&mut tx).await?;
        // The same fence orders this proof and new accepts. A signature
        // proves a lower bound only. Never assign a new item to a lost slot.
        let lost = witnessed.filter(|through| state.gap.is_none() && *through >= state.next_seq);
        if lost.is_some() {
            state.gap = Some(state.next_seq);
        }
        // Membership may have changed since the journal reader checked it.
        // Never disclose a later roster to a former member or rotated key.
        let provide = if let Some((((principal, device), key), _)) = custody {
            if self
                .roster
                .member(principal, device)
                .is_none_or(|member| member.principal != principal || member.key() != key)
            {
                return Err(BrokerError::not_found());
            }
            tx.get(StateTable::Registers, crate::closure::key())
                .await?
                .is_none()
        } else {
            false
        };
        let mut controls = Vec::new();
        let mut more = false;
        let mut looked = self.after_grants;
        if let (Some((_, cursor)), Some(anchor)) = (custody, &self.policy.custody)
            && provide
        {
            // A page at a time from where the custodian is, or from the grants on.
            let mut next = if cursor == Seq(u64::MAX) {
                let known = looked.filter(|known| known.grants == anchor.statement.through);
                let found = after_grants(&mut tx, anchor.statement.through, &state, known).await?;
                looked = found;
                // A long way back is walked in steps. The custodian asks again.
                more = found.is_some_and(|found| !found.complete);
                found
                    .filter(|found| found.complete)
                    .map(|found| found.first)
            } else {
                let next = next_control(&mut tx, cursor).await?;
                // Only a position this broker named is a cursor.
                if next.is_none() && cursor != state.controls.unwrap_or(Seq(0)) {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                next
            };
            while let Some(seq) = next {
                if controls.len() == MAX_CONTROL_MARKS {
                    more = true;
                    break;
                }
                controls.push(control_entry(&mut tx, seq).await?.mark);
                next = next_control(&mut tx, seq).await?;
            }
        }
        let through = match controls.last() {
            Some(mark) => mark.seq,
            None if more => Seq(u64::MAX),
            None => state.controls.unwrap_or(Seq(0)),
        };
        let at = state.stamp(at);
        if state != self.state {
            tx.put(StateTable::Registers, space_state_key(), encode(&state)?)
                .await?;
            tx.commit().await?;
            self.state = state;
        }
        if let Some(through) = lost {
            rtk_env::log::note!(
                Change,
                rtk_env::log::Step::Journal,
                "proof of lost positions closed this space until a newer backup accounts for them",
                from = false,
                to = true,
                space = self.space,
                first = state.next_seq,
                through
            );
        }
        self.after_grants = looked;
        let head = if provide && state.gap.is_none() {
            self.policy
                .custody
                .clone()
                .map(|anchor| rtk_proto::custody::CustodyHead {
                    controls,
                    through,
                    more,
                    ..self.roster.custody_head(anchor)
                })
        } else {
            None
        };
        Ok(Observed {
            through: state
                .gap
                .is_none()
                .then(|| Seq(state.next_seq.0.saturating_sub(1))),
            at,
            custody: head,
        })
    }

    fn retry_after(&self) -> DurationMs {
        DurationMs::from_millis(self.shared.limits.retry_after_ms)
    }

    /// Requests to read a file are sealed to this key as well, so a space that a restore left
    /// closed still hands it out.
    async fn file_key(
        &mut self,
        caller: &Caller,
    ) -> BrokerResult<Signed<rtk_proto::files::SequencerKey>> {
        self.member(caller)?;
        let lease = self.notice_fence().await?;
        let space = self.space;
        self.shared.journals.require_serving()?;
        let mut tx = self.shared.journals.primary.sequenced(space, lease).await?;
        self.shared.blobs.require_authority(&mut tx).await?;
        let dir = self.shared.blobs.dir.clone();
        let keys = self.shared.keys.clone();
        let now = self.shared.now();
        let signed = run_compute(&self.shared, move || {
            crate::sequencer_key::publish(&dir, &keys, space, lease.generation, now)
        })
        .await?;
        tx.commit().await?;
        Ok(signed)
    }

    /// The lease for anything new in the space, refused while a restore left it closed.
    async fn writable(&mut self) -> BrokerResult<SequencerLease> {
        self.require_whole()?;
        let lease = self.fence().await?;
        self.settle_takeover().await?;
        self.require_whole()?;
        Ok(lease)
    }

    /// The lease for a decision that the journals carry, which a closed space takes too (§19): it
    /// needs no position in the log, and members learn of it from what the journal feeds.
    async fn decidable(&mut self) -> BrokerResult<SequencerLease> {
        let lease = self.fence().await?;
        self.settle_takeover().await?;
        Ok(lease)
    }

    /// Whether the log up to `seq` is the one that members hold. From the gap on, another history
    /// may have given the position to something else.
    fn undisputed(&self, seq: Seq) -> BrokerResult<()> {
        match self.state.gap {
            Some(gap) if seq >= gap => Err(BrokerError::refused(Outcome::BrokerRecordRegressed)),
            _ => Ok(()),
        }
    }

    /// The primary lacks messages that some member may hold (§19): the space can be read,
    /// and nothing may take a position in it.
    fn require_whole(&self) -> BrokerResult<()> {
        match self.state.gap {
            None => Ok(()),
            Some(_) => Err(BrokerError::refused(Outcome::BrokerRecordRegressed)),
        }
    }

    /// The lease, acquiring it (and advancing every store's fence) on first use. By itself it
    /// serves only what reading needs.
    async fn fence(&mut self) -> BrokerResult<SequencerLease> {
        if let Some(archive) = self.shared.archive_for(self.space) {
            // Do not advance the retired fence. The primary and journal
            // still check the opening lease on each transaction.
            return Ok(archive.lease);
        }
        if let Some(lease) = self.lease.as_ref().map(|owned| owned.lease) {
            self.shared
                .journals
                .repair_evidence(self.space, false)
                .await?;
            if self.shared.leases.held(Scope::Space(self.space)) != Some(lease) {
                return Err(BrokerError::refused(Outcome::Fenced));
            }
            return Ok(lease);
        }
        let owned = acquire_space_lease(&self.shared, self.space).await?;
        let lease = owned.lease;
        self.shared
            .journals
            .repair_evidence(self.space, true)
            .await?;
        if self.shared.leases.held(Scope::Space(self.space)) != Some(lease) {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        // Another broker may have restored the space since this one read it.
        self.read_gap().await?;
        self.lease = Some(owned);
        self.taken_over = true;
        Ok(lease)
    }

    async fn read_gap(&mut self) -> BrokerResult<()> {
        if let Some(bytes) = self
            .shared
            .journals
            .primary
            .read_register(self.space, space_state_key())
            .await?
        {
            self.state.gap = decode::<SpaceState>(&bytes)?.gap;
        }
        Ok(())
    }

    /// The cancellation boundary is acquisition of the fence used to write.
    /// A discarded discovery transaction does not admit the operation. Once
    /// admitted, the actor owns it through publication even if its caller ends.
    async fn begin(&mut self, lease: SequencerLease) -> BrokerResult<P::Txn> {
        let primary = self.shared.journals.primary.clone();
        let Some((closer, expires)) = self.command_session.take() else {
            return Ok(primary.sequenced(self.space, lease).await?);
        };
        // The space's own time never goes back, so after a clock that ran ahead it is no measure of
        // a session, which ends by the broker's clock.
        let shared = self.shared.clone();
        let remaining =
            std::time::Duration::from_millis(expires.saturating_since(shared.now()).as_millis());
        let tx = tokio::select! {
            biased;
            () = closer.closed() => return Err(BrokerError::refused(closer.reason().unwrap_or(Outcome::TimedOut))),
            () = tokio::time::sleep(remaining) => { closer.close(Outcome::TimedOut); return Err(BrokerError::refused(Outcome::TimedOut)); }
            tx = primary.sequenced(self.space, lease) => tx?,
        };
        if let Some(reason) = crate::session::ended(&closer, expires, shared.now()) {
            return Err(BrokerError::refused(reason));
        }
        Ok(tx)
    }

    /// Journal-only commands recheck the session under their apply fence, before the append.
    fn session_validation(
        &mut self,
    ) -> impl FnOnce() -> rtk_store::StoreResult<()> + Send + 'static {
        let session = self.command_session.take();
        let clock = self.shared.clock.clone();
        move || match session
            .and_then(|(closer, expires)| crate::session::ended(&closer, expires, clock.now()))
        {
            Some(reason) => Err(rtk_store::StoreError::Refused(reason)),
            None => Ok(()),
        }
    }

    /// After a `fenced` refusal, stop when it came from the storage fence: this broker no longer
    /// sequences here. A decision's own `fenced` (a losing claim contender, a stale claim
    /// generation) leaves the sequencer in place, so the fence is probed before deposing.
    async fn fenced<T>(&mut self, result: BrokerResult<T>) -> BrokerResult<T> {
        if let Err(BrokerError::Refused(Outcome::Fenced)) = &result
            && let Some(lease) = self.lease.as_ref().map(|owned| owned.lease)
            && let Err(rtk_store::StoreError::Fenced) = self
                .shared
                .journals
                .primary
                .sequenced(self.space, lease)
                .await
        {
            self.deposed = true;
            note!(
                Warn,
                Step::Broker,
                "storage fence refused this sequencer; stopping",
                space = self.space
            );
        }
        result
    }

    async fn handle(&mut self, mut command: Command) {
        // Maintenance retries include pending journal repair. Check the schedule before
        // touching either store, so a live actor cannot bypass backoff (PRD §8.1, §19).
        if matches!(command, Command::RetentionTick)
            && self
                .shared
                .retention_deadlines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&self.space)
                .is_some_and(|at| *at > self.now())
        {
            return;
        }
        let caller = match &mut command {
            Command::ForceClose { caller, .. }
            | Command::Floor { caller, .. }
            | Command::Quorum { caller, .. }
            | Command::BudgetSettle { caller, .. }
            | Command::Create { caller, .. }
            | Command::Send { caller, .. }
            | Command::IdentityMembership { caller, .. }
            | Command::Commit { caller, .. }
            | Command::Subscribe { caller, .. }
            | Command::GrantFence { caller, .. }
            | Command::CurrentPolicy { caller, .. }
            | Command::FileRead { caller, .. }
            | Command::FileKey { caller, .. }
            | Command::Rights { caller, .. }
            | Command::Receipts { caller, .. }
            | Command::Denied { caller, .. }
            | Command::Reports { caller, .. }
            | Command::Policy { caller, .. }
            | Command::Burn { caller, .. }
            | Command::ModeratePost { caller, .. }
            | Command::JoinRequest { caller, .. }
            | Command::Compact { caller, .. }
            | Command::Readmitters { caller, .. }
            | Command::Leave { caller, .. }
            | Command::BridgeHandoff { caller, .. }
            | Command::Evidence { caller, .. } => Some(caller),
            _ => None,
        };
        if let Some(caller) = caller {
            match self.shared.probationary(caller.org, caller.principal).await {
                Ok(probationary) => caller.probationary |= probationary,
                Err(error) => {
                    refuse(command, error);
                    return;
                }
            }
        }
        // A failed authority commit may have left this space's view behind its journal: settle
        // it before deciding anything from it, and refuse while it cannot be (§19: nothing acts
        // on primary state between the commit point and its application). Reads of the stored
        // log and the roster do not depend on it.
        let reads = matches!(
            command,
            Command::Member { .. }
                | Command::Subscribe { .. }
                | Command::Exists { .. }
                | Command::Repair
                | Command::LeaseLost
        );
        if !reads && self.shared.journals.needs_repair(Scope::Space(self.space)) {
            // Repair already committed work independently of the new caller's lifetime.
            let session = self.command_session.take();
            let repaired = self.refresh().await;
            self.command_session = session;
            if let Err(error) = repaired {
                if matches!(command, Command::RetentionTick) {
                    retention::retry(&self.shared, self.space, &error);
                }
                refuse(command, error);
                return;
            }
        }
        // Nothing else is sequenced before a notice that a failure left behind: its journal entry
        // already names its position.
        if !reads
            && !matches!(command, Command::RetentionTick)
            && let Err(error) = self.settle_notices().await
        {
            refuse(command, error);
            return;
        }
        match command {
            Command::Observe {
                at,
                custody,
                witnessed,
                reply,
            } => {
                let result = self.observe(at, custody, witnessed).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::RetentionTick => self.maintain_retention().await,
            Command::SettleFiles { reply } => drop(reply.send(Ok(()))),
            Command::SecretRevocation {
                credential,
                event,
                reply,
            } => {
                let result = match self.notice_fence().await {
                    Ok(lease) => {
                        let slot = self.notice_slot(self.now());
                        let committed = match self.unplaced().await {
                            Ok(earlier) => {
                                crate::authority::commit_secret(
                                    &self.shared,
                                    lease,
                                    &credential,
                                    event,
                                    slot,
                                    earlier,
                                )
                                .await
                            }
                            Err(error) => Err(error),
                        };
                        if matches!(
                            committed,
                            Ok(crate::wire::SecretRevocationAck::Committed { .. })
                        ) {
                            // The journal already decided. A lost caller no longer
                            // cancels publishing, and losing the second write is
                            // never a refusal of the first. Retry by issuer and
                            // target or recover via noticed_through on restart.
                            self.command_session = None;
                            let published = self.publish_notices().await;
                            if let Err(error) = self.fenced(published).await {
                                note!(
                                    Warn,
                                    Step::Journal,
                                    "a decided notice is not published yet",
                                    space = self.space,
                                    outcome = rtk_types::HasOutcome::outcome(&error)
                                );
                                Err(BrokerError::refused(Outcome::OutcomeUnknown {
                                    reason: None,
                                }))
                            } else {
                                committed
                            }
                        } else {
                            committed
                        }
                    }
                    Err(error) => Err(error),
                };
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::ForceClose {
                caller,
                change,
                reply,
            } => {
                let result = self.force_close(caller, change).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Floor {
                caller,
                change,
                reply,
            } => {
                let result = self.change_floor(caller, change).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Quorum {
                caller,
                watch,
                reply,
            } => {
                let result = self.watch_quorum(caller, watch).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::BudgetSettle {
                caller,
                settle,
                reply,
            } => {
                let result = self.settle_budget(caller, settle).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Deliver {
                recipient,
                seqs,
                reply,
            } => {
                let requests: Vec<_> = seqs.into_iter().map(|seq| (recipient, seq)).collect();
                let result = self.deliver_batch(&requests).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::MemberTransport {
                abroad,
                device,
                operation,
                reply,
            } => {
                let result = async {
                    self.shared.journals.require_not_fail_closed()?;
                    if self.shared.journals.needs_repair(Scope::Space(self.space)) {
                        self.refresh().await?;
                    }
                    let declaration = operation
                        .declaration(&self.shared, self.space, device)
                        .await?;
                    // Refuse before staging a binding or storing a new event. A
                    // reader may still advance, seal or remove what it held.
                    let lease = if declaration.is_some() || operation.stores_event() {
                        self.writable().await?
                    } else {
                        self.fence().await?
                    };
                    let tx = self.begin(lease).await?;
                    let seq = operation
                        .apply(tx, device, self.now(), self.shared.limits.max_connections)
                        .await?;
                    if let Some(event) = declaration {
                        if abroad {
                            self.append_hosted(event).await?;
                        } else {
                            self.hosted_event(event).await?;
                        }
                    }
                    Ok(seq)
                }
                .await;
                let result = self.fenced(result).await;
                if rtk_env::failpoint!("broker.before_member_transport_reply").is_ok() {
                    let _ = reply.send(result);
                }
            }
            Command::ReadClaim {
                caller,
                message,
                request,
                reply,
            } => {
                let result = self.read_claim(&caller, message, request).await;
                let result = self.fenced(result).await;
                if rtk_env::failpoint!("broker.before_read_claim_reply").is_ok() {
                    let _ = reply.send(result);
                }
            }
            Command::DeliveryState {
                target,
                device,
                reply,
            } => {
                let result = self.delivery_state(target, device).await;
                let _ = reply.send(result);
            }
            Command::Session { command, .. } => {
                refuse(*command, BrokerError::refused(Outcome::Malformed))
            }
            Command::Create {
                caller,
                create,
                reply,
            } => {
                let result = self.create(caller, create).await;
                let result = self.fenced(result).await;
                if rtk_env::failpoint!("broker.before_create_reply").is_ok() {
                    let _ = reply.send(result);
                }
            }
            Command::Send {
                caller,
                message,
                parent,
                bundled,
                decision,
                reply,
            } => {
                let result = self.send(caller, *message, parent, bundled, decision).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Reading { caller, reply } => {
                let _ = reply.send(self.reading(caller.as_ref()).await);
            }
            Command::ModeratePost {
                caller,
                moderation,
                reply,
            } => {
                let result = self.moderate_post(&caller, moderation).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::Exists { reply } => {
                let _ = reply.send(Ok(self.exists()));
            }
            Command::IdentityMembership {
                caller,
                permission,
                vouched,
                reply,
            } => {
                let result = self
                    .upgrade_identity_membership(caller, permission, vouched)
                    .await;
                let _ = reply.send(result);
            }
            Command::Commit {
                caller,
                commit,
                envelope,
                vouched,
                reply,
            } => {
                let result = self.commit(caller, *commit, envelope, vouched).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Subscribe {
                caller,
                after,
                subscriber,
                reply,
            } => {
                let result = self.subscribe(caller, after, subscriber).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::Member {
                caller,
                after,
                reply,
            } => {
                let mut reply = reply;
                tokio::select! {
                    biased;
                    () = reply.closed() => {}
                    result = self.reader(&caller, after) => {
                        let _ = reply.send(result);
                    }
                }
            }
            Command::GrantFence {
                caller,
                applied,
                reply,
            } => {
                let result = self.grant_fence(caller, applied).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::CurrentPolicy { caller, reply } => {
                let current = self
                    .member(&caller)
                    .map(|_| crate::retention_policy::Current {
                        space: self.space,
                        policy: self.policy.clone(),
                        retention: self
                            .retention_policy
                            .filter(|_| self.state.pending_floor.is_none())
                            .map(|(_, class)| class),
                    });
                let _ = reply.send(current);
            }
            Command::FileRead {
                caller,
                request,
                visibility,
                reply,
            } => {
                let result = self.read_file(&caller, *request, &visibility).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::FileKey { caller, reply } => {
                let result = self.file_key(&caller).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::Rights { caller, reply } => {
                // In a closed space what is there can be read and burned, and what was under way
                // settled. No other right is of use: no link, gateway or hook of it is created
                // (§8.4).
                let _ = reply.send(self.member(&caller).map(|_| {
                    let mut held = self.rights_of(caller.principal);
                    if self.closure.is_some() {
                        held.retain(|right| {
                            [
                                rights::READ,
                                rights::BURN,
                                rights::REPORT,
                                rights::RECONCILE,
                            ]
                            .contains(&right.as_str())
                        });
                    }
                    held
                }));
            }
            Command::Receipts {
                caller,
                receipts,
                reply,
            } => {
                let result = self.receipts(caller, receipts).await;
                let result = self.fenced(result).await;
                rtk_env::failpoints::rendezvous("broker.before_receipt_reply").await;
                let _ = reply.send(result);
            }
            Command::Denied {
                caller,
                denial,
                reply,
            } => {
                let result = self.denied(caller, denial).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::Reports {
                caller,
                taken,
                reply,
            } => {
                let result = self.reports(caller, taken).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::Policy {
                caller,
                change,
                retention,
                reply,
            } => {
                let result = self.change_policy(caller, change, retention).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Burn {
                caller,
                target,
                authorization,
                reply,
            } => {
                let result = self.burn(caller, target, authorization).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::JoinRequest {
                caller,
                request,
                sealed,
                response,
                recipient,
                reply,
            } => {
                let result = self
                    .join_request(caller, request, sealed, response, recipient)
                    .await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::BridgeHandoff {
                caller,
                registration,
                invitation,
                offer,
                welcome,
                recipient,
                reply,
            } => {
                let result = self
                    .bridge_handoff(caller, registration, invitation, offer, welcome, recipient)
                    .await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::BridgeHandoffs {
                caller,
                visibility,
                reply,
            } => {
                // This query never mutates the actor. The session owns its deadline.
                // Even a queued query may already have lost its receiver.
                let mut reply = reply;
                tokio::select! {
                    biased;
                    () = reply.closed() => {}
                    result = self.bridge_handoffs(&caller, &visibility) => {
                        let _ = reply.send(result);
                    }
                }
            }
            Command::Compact {
                caller,
                submit,
                reply,
            } => {
                let result = self.compact(&caller, *submit).await;
                let _ = reply.send(self.fenced(result).await);
            }
            Command::Readmitters { caller, reply } => {
                let _ = reply.send(self.readmitters(&caller));
            }
            Command::Leave {
                refused,
                caller,
                read,
                reply,
            } => {
                let result = self.leave(&caller, read, refused).await;
                let _ = reply.send(self.fenced(result).await);
            }
            #[cfg(feature = "gateway-links")]
            Command::OpenJoinExchange {
                request,
                requester,
                approver,
                expires,
                reply,
            } => {
                let result = self
                    .open_join_exchange(request, requester, approver, expires)
                    .await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::JoinCard { reply } => {
                let result = if self.policy.visibility != Discoverability::Private
                    && !self
                        .shared
                        .directory
                        .suppresses(rtk_proto::CardSubject::Space(self.space))
                    && self.closure.is_none()
                {
                    match admission_suspended(
                        &self.shared.journals.primary,
                        self.space,
                        &self.policy,
                    )
                    .await
                    {
                        Err(error) => Err(error),
                        Ok(true) => Err(BrokerError::not_found()),
                        Ok(false) => self
                            .policy
                            .card
                            .as_ref()
                            .ok_or_else(BrokerError::not_found)
                            .and_then(|card| {
                                Ok(Accepted {
                                    seq: None,
                                    data: Some(encode(card)?),
                                })
                            }),
                    }
                } else {
                    Err(BrokerError::not_found())
                };
                let _ = reply.send(result);
            }
            Command::Evidence {
                caller,
                approvals_through,
                event,
                reply,
            } => {
                let result = self.evidence(caller, event, approvals_through).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Authority { event, reply } => {
                let result = self.hosted_event(event).await;
                let result = self.fenced(result).await;
                let _ = reply.send(result);
            }
            Command::Repair => {
                let result = async {
                    self.writable().await?;
                    self.shared
                        .journals
                        .repair_evidence(self.space, true)
                        .await?;
                    self.refresh().await
                }
                .await;
                if let Err(error) = self.fenced(result).await {
                    note!(
                        Warn,
                        Step::Journal,
                        "space journal repair will be retried",
                        space = self.space,
                        outcome = rtk_types::HasOutcome::outcome(&error),
                        development_detail = rtk_env::log::causes(&error)
                    );
                }
            }
            Command::LeaseLost => {
                // A delayed notification can reach a replacement actor.
                if self.shared.leases.held(Scope::Space(self.space)).is_none() {
                    self.lease = None;
                    self.deposed = true;
                }
            }
        }
    }

    /// Commit a hosted service's authority event for this space, journal-first (§19): the
    /// service decided who may; the space must exist here.
    async fn hosted_event(
        &mut self,
        event: rtk_proto::AuthorityEvent,
    ) -> BrokerResult<AuthorityAck> {
        self.shared.journals.require_not_fail_closed()?;
        if !self.exists() || event.scope() != Scope::Space(self.space) {
            return Err(BrokerError::not_found());
        }
        if matches!(
            event,
            rtk_proto::AuthorityEvent::RegistrationDeclared { .. }
        ) {
            self.require_open()?;
        }
        self.append_hosted(event).await
    }

    /// Append an event of a hosted service, here or in a scope that keeps webhooks for a partner's space.
    async fn append_hosted(
        &mut self,
        event: rtk_proto::AuthorityEvent,
    ) -> BrokerResult<AuthorityAck> {
        // What ends an access is taken in a space that a restore closed too.
        let ends = matches!(
            event,
            rtk_proto::AuthorityEvent::LinkEnded { .. }
                | rtk_proto::AuthorityEvent::RegistrationRemoved { .. }
        );
        let lease = match ends {
            true => self.fence().await?,
            false => self.writable().await?,
        };
        let validate = self.session_validation();
        let declaration = match &event {
            rtk_proto::AuthorityEvent::RegistrationDeclared {
                registration,
                registrant,
                kind,
                device,
                ..
            } => Some((*registration, *registrant, *kind, *device)),
            _ => None,
        };
        let outcome = self
            .shared
            .journals
            .commit_authority(lease, &event, move |tx| {
                Box::pin(async move {
                    use rtk_store::ApplyTxn;
                    validate()?;
                    if let Some((registration, registrant, kind, device)) = declaration
                        && let Some(bytes) = tx
                            .get(crate::journal::registration_owner_key(registration))
                            .await?
                        && decode::<(PrincipalId, rtk_proto::RegistrationKind, Option<DeviceId>)>(
                            &bytes,
                        )
                        .map_err(|error| rtk_store::StoreError::Invalid(error.to_string()))?
                            != (registrant, kind, device)
                    {
                        return Err(rtk_store::StoreError::Refused(Outcome::PolicyDenied));
                    }
                    Ok(())
                })
            })
            .await?;
        Ok(ack(&outcome))
    }

    /// What the broker can tell a consent filter about a sender from the header and its own
    /// state: the sender, its org, its roles here, the space and the thread.
    fn consent_world(
        &self,
        caller: &Caller,
        header: &rtk_proto::PublicHeader,
    ) -> rtk_policy::ConsentWorld {
        rtk_policy::ConsentWorld {
            sender: Some(caller.principal),
            sender_org: Some(caller.org),
            sender_roles: self
                .policy
                .roles_of(caller.principal)
                .into_iter()
                .map(|role| (self.space, role))
                .collect(),
            space: Some(self.space),
            thread: Some(header.thread),
            ..rtk_policy::ConsentWorld::default()
        }
    }

    /// The caller's roster entry; a non-member gets the uniform not-found (§13.9). The entry
    /// binds the device to the key its admitting commit named: a session of the same device ID
    /// with any other key is not that member until a commit admits the new key.
    fn member(&self, caller: &Caller) -> BrokerResult<&RosterEntry> {
        if !self.exists() {
            return Err(BrokerError::not_found());
        }
        self.roster
            .member(caller.principal, caller.device)
            .filter(|entry| entry.matches_caller(caller, crate::wire::MemberKey::Current))
            .ok_or_else(BrokerError::not_found)
    }

    /// What the caller may read of the space, having read up to `after`: a member, or a device whose
    /// sequenced rotation moved it off the key its session still authenticates (§4.5), which learns
    /// from the space that its rotation landed. The previous key cannot write. A device
    /// that was removed since reads up to its removal and nothing later, also when it was added
    /// again meanwhile, or added and removed again: it cannot follow a stay before it knows that the
    /// one before ended. One that was readmitted by the very commit that ended its old stay (§4.6
    /// step 4), and asks from right before that commit, follows the next stay: the commit is all that
    /// is left of the old.
    async fn reader(&self, caller: &Caller, after: Seq) -> BrokerResult<Recipient> {
        if !self.exists() {
            return Err(BrokerError::not_found());
        }
        reader_in(
            &self.shared.journals.primary,
            self.space,
            &self.roster,
            caller,
            after,
        )
        .await
    }

    /// The checks every write by a member passes first.
    async fn member_write(&self, caller: &Caller) -> BrokerResult<()> {
        self.shared.journals.require_not_fail_closed()?;
        self.member(caller)?;
        if self.shared.caller_revoked(caller).await? {
            // The broker denies a revoked party's sends until its Removes land (§4.7).
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        Ok(())
    }

    /// Re-read the space's state under the fence and reload what changed underneath this actor
    /// (another holder of the same lease serializes behind the same lock, INV-STO-9).
    async fn sync(&mut self, txn: &mut P::Txn) -> BrokerResult<SpaceState> {
        self.resolve_wakes(txn).await?;
        let state: SpaceState = match txn.get(StateTable::Registers, space_state_key()).await? {
            Some(bytes) => decode(&bytes)?,
            None => return Err(BrokerError::not_found()),
        };
        // Every checkpoint advances wake_seq in the same transaction. The
        // already fenced space-state read validates the cache on local sends.
        if state.wake_seq != self.cached_wake_seq {
            let bytes = txn
                .get(StateTable::Registers, wake_history_key())
                .await?
                .ok_or(BrokerError::Failed("missing wake checkpoint"))?;
            (
                self.budgets,
                self.coalescer,
                self.cycles,
                self.wake_trace_started,
            ) = Self::restore_wakes(&self.shared, self.space, decode(&bytes)?);
            self.cached_wake_seq = state.wake_seq;
        }
        if state.roster_version != self.state.roster_version {
            let roster = match txn.get(StateTable::Registers, roster_key()).await? {
                Some(bytes) => decode(&bytes)?,
                None => Roster::default(),
            };
            self.install_roster(roster);
        }
        if state.policy_generation != self.policy.generation
            && let Some(bytes) = self
                .shared
                .journals
                .authority_at(Some(txn), Scope::Space(self.space), policy_key())
                .await?
        {
            self.retention_policy = self
                .shared
                .journals
                .authority_at(
                    Some(txn),
                    Scope::Space(self.space),
                    crate::retention_policy::key(),
                )
                .await?
                .map(|bytes| decode(&bytes))
                .transpose()?;
            self.policy = decode(&bytes)?;
            self.floor = self
                .shared
                .journals
                .authority_at(
                    Some(txn),
                    Scope::Space(self.space),
                    crate::floor::state_key(),
                )
                .await?
                .map(|bytes| decode(&bytes))
                .transpose()?
                .flatten();
        }
        self.state = state;
        Ok(state)
    }

    fn install_roster(&mut self, roster: Roster) {
        if *self.roster == roster {
            return;
        }
        self.roster = Arc::new(roster);
        self.snapshots.send_replace(self.roster.clone());
    }

    fn drain(&mut self) {
        let drained = self.drained.load(Ordering::Acquire);
        let newly = drained.saturating_sub(self.consumed);
        for _ in 0..newly {
            self.backlog.pop_front();
        }
        self.consumed = drained;
    }

    fn accept(
        &self,
        machine: &Sequencer,
        now: Timestamp,
        request: &SendRequest,
    ) -> BrokerResult<SequencerDecision> {
        let result = machine.accept(now, request.clone());
        if let Some(sink) = self.shared.trace.get() {
            let input = machine.trace_accept(request.clone());
            sink.record(rtk_env::TraceRecord::new(
                input.machine(),
                rtk_codec::to_vec(&input).unwrap_or_default(),
                rtk_delivery::trace::encode(&result).unwrap_or_default(),
                now,
            ));
        }
        Ok(result?)
    }

    /// The sequencer machine rebuilt from the stored next sequence and the fan-out backlog.
    fn machine(&mut self, lease: SequencerLease, next_seq: Seq) -> BrokerResult<Sequencer> {
        self.drain();
        let config = SequencerConfig {
            queue_limit: self.shared.limits.space_queue_limit,
            retry_after: self.retry_after(),
        };
        let backlog: Vec<StoredAcceptance> = self
            .backlog
            .iter()
            .filter(|row| row.accepted.seq < next_seq)
            .cloned()
            .collect();
        let mut machine = Sequencer::from_stored(
            self.space,
            lease.generation,
            holder_device(lease),
            next_seq,
            config,
            backlog,
        )?;
        machine.set_quorum(QuorumStatus::Established);
        Ok(machine)
    }

    async fn create(&mut self, caller: Caller, create: SpaceCreate) -> BrokerResult<SpaceCreated> {
        self.shared.journals.require_not_fail_closed()?;
        let shared = self.shared.clone();
        let now = self.now();
        // A creation interrupted after its policy generation committed (and was applied, at
        // the latest by the startup repair) but before the creator's roster entry was written
        // leaves a space with that policy and no members: the creator's retry with the same
        // policy completes it.
        let interrupted = self.exists()
            && self.roster.members.is_empty()
            && self.policy == create.policy
            && holds(&self.rights_of(caller.principal), rights::ADMIN);
        if self.exists() && !interrupted {
            // Retrying creation claims write authority, so only the current key counts.
            if self.member(&caller).is_ok() {
                let lease = self.writable().await?;
                return Ok(SpaceCreated {
                    space: self.space,
                    generation: lease.generation,
                });
            }
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if interrupted {
            let lease = self.writable().await?;
            return self.finish_create(caller, create, lease).await;
        }
        if !shared.limiter.allow_identity(
            "space-creation",
            &caller,
            shared.rates.space_creation,
            &shared.rates,
            now,
        ) {
            return Err(BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(shared.rates.space_creation.per_ms),
            });
        }
        let policy = create.policy;
        policy.validate(self.space)?;
        if policy.spend_through.is_some() {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        self.check_anchor(&policy, &caller, Seq(0))?;
        if policy
            .succession
            .as_ref()
            .is_some_and(|p| !shared.keys.is_own(&p.origin))
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if policy.succession.is_some() {
            shared
                .keys
                .retain_member_projection(&shared.state_directory)?;
        }
        if let Some(pair) = policy
            .succession
            .as_ref()
            .and_then(|plan| plan.pair.as_ref())
        {
            if pair.bridge != caller.principal
                || !matches!(
                    caller.certificate.statement.key_custody,
                    rtk_types::KeyCustody::OperatedBy(_)
                )
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            if let Some((person, device, key)) = pair.represented
                && !shared.kt.entry(person)?.is_some_and(|entry| {
                    entry.devices.iter().any(|cert| {
                        cert.principal == person && cert.device == device && cert.device_key == key
                    })
                })
            {
                return Err(BrokerError::refused(Outcome::NotAdmitted));
            }
        }
        let creator_rights = policy.rights_of(caller.principal);
        if policy.generation != Generation(1)
            || !holds(&creator_rights, rights::ADMIN)
            || !policy.lock_permits(caller.principal)
            || (policy.lists() && !holds(&creator_rights, rights::LIST))
            || ((policy.card.is_some() || policy.lists()) && caller.probationary)
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if let Some(card) = &policy.card {
            card.verify(&caller.key)?;
            shared.charge_card(&caller, now)?;
        }
        let lease = self.writable().await?;
        let event = rtk_proto::AuthorityEvent::PolicyGeneration {
            space: self.space,
            generation: policy.generation,
            policy: encode(&policy)?,
        };
        let validate = self.session_validation();
        let creator = crate::membership::Creator {
            epoch: create.epoch,
            device: caller.device,
            entry: creator_entry(&caller),
        };
        // In one entry with the policy, so that an interrupted creation loses neither (§8.3).
        shared
            .journals
            .commit_authority_data(
                lease,
                &event,
                event.dedup_key()?,
                crate::journal::AuthorityData {
                    creator: Some(Box::new(creator)),
                    retention: create.retention,
                    ..Default::default()
                },
                move |_| Box::pin(async move { validate() }),
            )
            .await?;
        self.retention_policy = create
            .retention
            .map(|retention| (policy.generation, retention));
        self.finish_create(caller, SpaceCreate { policy, ..create }, lease)
            .await
    }

    /// Write the creator's roster entry and the space state once the policy generation is
    /// committed.
    async fn finish_create(
        &mut self,
        caller: Caller,
        create: SpaceCreate,
        lease: SequencerLease,
    ) -> BrokerResult<SpaceCreated> {
        let shared = self.shared.clone();
        let policy = create.policy;
        let mut txn = self.begin(lease).await?;
        let stored: Option<SpaceState> = txn
            .get(StateTable::Registers, space_state_key())
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        let mut state = stored.unwrap_or(SpaceState {
            next_seq: Seq(1),
            epoch: create.epoch,
            roster_version: 0,
            policy_generation: policy.generation,
            noticed_through: 0,
            changes: None,
            controls: None,
            approval_revocation: None,
            last_at: None,
            wake_seq: None,
            retention_revision: None,
            pending_floor: None,
            spend_after: None,
            gap: None,
        });
        let mut roster = match txn.get(StateTable::Registers, roster_key()).await? {
            Some(bytes) => decode::<Roster>(&bytes)?,
            None => Roster {
                epoch: create.epoch,
                ..Roster::default()
            },
        };
        // The policy journal may already have installed the creator. The
        // file inventory still belongs to this original creation transaction.
        if state.next_seq == Seq(1)
            && txn
                .get(StateTable::Registers, crate::blob::inventory_key())
                .await?
                .is_none()
            && matches!(
                policy.lock,
                rtk_identity::MembershipLock::Pair { .. }
                    | rtk_identity::MembershipLock::BridgedPair { .. }
                    | rtk_identity::MembershipLock::UnlinkedBridgedPair { .. }
                    | rtk_identity::MembershipLock::None
            )
        {
            txn.put(
                StateTable::Registers,
                crate::succession::projection_key(),
                encode(&shared.keys.projection_id(self.space)?)?,
            )
            .await?;
            txn.put(
                StateTable::Registers,
                crate::blob::inventory_key(),
                encode(&crate::blob::Inventory::new())?,
            )
            .await?;
        }
        if roster.members.is_empty() {
            roster.members.insert(caller.device, creator_entry(&caller));
            state.roster_version = state.roster_version.saturating_add(1);
        } else if !roster
            .member(caller.principal, caller.device)
            .is_some_and(|entry| entry.matches_caller(&caller, crate::wire::MemberKey::Current))
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        state.policy_generation = policy.generation;
        txn.put(StateTable::Registers, roster_key(), encode(&roster)?)
            .await?;
        txn.put(StateTable::Registers, space_state_key(), encode(&state)?)
            .await?;
        if txn
            .get(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
            )
            .await?
            .is_none()
        {
            txn.put(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
                encode(&Option::<Timestamp>::None)?,
            )
            .await?;
            self.retention_next = None;
        }
        txn.commit().await?;
        self.state = state;
        self.install_roster(roster);
        self.policy = policy;
        if self.policy.visibility == Discoverability::Listed {
            shared.directory.set(
                rtk_proto::CardSubject::Space(self.space),
                self.policy.card.clone(),
            );
        }
        self.publish_committed().await;
        note!(Info, Step::Broker, "space created", space = self.space);
        Ok(SpaceCreated {
            space: self.space,
            generation: lease.generation,
        })
    }

    async fn grant_fence(&mut self, caller: Caller, applied: Seq) -> BrokerResult<()> {
        self.member_write(&caller).await?;
        let lease = self.writable().await?;
        let mut tx = self.begin(lease).await?;
        let state = self.sync(&mut tx).await?;
        self.member(&caller)?;
        let quorum = self.succession_quorum();
        // Older stores without the watermark require a fully caught-up issuer.
        let head = tx
            .get(StateTable::Registers, grant_head_key())
            .await?
            .map(|bytes| decode::<Seq>(&bytes))
            .transpose()?
            .unwrap_or(Seq(state.next_seq.0.saturating_sub(1)));
        let mut machine = self.machine(lease, state.next_seq)?;
        machine.set_quorum(quorum);
        machine.check_grant(applied, head)?;
        tx.commit().await?;
        Ok(())
    }

    /// Whether enough of those who can appoint a successor are on this side of a partition between
    /// organizations. If they aren't, the others may have appointed one already, so this server issues
    /// no claim and no grant until it hears from them again (§18.4). Messages go on: what came after the
    /// agreed position is not part of the history then.
    fn succession_quorum(&self) -> QuorumStatus {
        let Some(plan) = self.policy.succession.as_ref() else {
            return QuorumStatus::Established;
        };
        let Ok((named, required)) = plan
            .quorum(&self.policy.lock)
            .map_err(|_| ())
            .and_then(|quorum| quorum.required().map_err(|_| ()))
        else {
            // Nobody can appoint a successor by such a rule.
            return QuorumStatus::Established;
        };
        // The k is published with the rule. Who votes are those who hold the right now (§12.2).
        let voters: BTreeSet<_> = if plan.group.is_some() {
            let members = self.roster.members.values().map(|entry| entry.principal);
            members
                .filter(|principal| holds(&self.rights_of(*principal), rights::ADMIN))
                .collect()
        } else {
            named
        };
        if voters.len() < required {
            return QuorumStatus::Established;
        }
        let reached = voters.iter().filter(|voter| self.is_reached(**voter));
        let reached = reached.count();
        if reached >= required {
            return QuorumStatus::Established;
        }
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "too few of those who can appoint a successor are in reach for claims and grants",
            reached,
            required
        );
        QuorumStatus::Lost
    }

    /// Whether the server that homes `principal` is this one or linked to it. Somebody whose server is
    /// this one counts also when they are away: no other server speaks for them.
    fn is_reached(&self, principal: PrincipalId) -> bool {
        let (Some(federation), Some(org)) = (&self.shared.federation, self.partner_org(principal))
        else {
            return true;
        };
        // In a cluster the partner can be linked to another of its servers than this one, which
        // passes on the sessions of the partner's people.
        !federation.is_cut_off(org)
            || self
                .roster
                .devices_of(principal)
                .any(|device| self.shared.hub.is_online((principal, device)))
    }

    async fn require_open_at(&mut self, txn: &mut P::Txn) -> BrokerResult<()> {
        self.closure = txn
            .get(StateTable::Registers, crate::closure::key())
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        self.require_open()
    }

    /// The actor could not hold the writer during repair. Recheck the caller
    /// against the applied records on the new connection, keeping any stricter
    /// restriction supplied by its home. The roster and policy are synced by
    /// version, but the retention deadline can change without either version.
    async fn recheck_acceptance(
        &mut self,
        tx: &mut P::Txn,
        caller: &mut Caller,
        lease: SequencerLease,
    ) -> BrokerResult<()> {
        let scope = Scope::Space(self.space);
        let shared = &self.shared;
        shared.journals.require_not_fail_closed()?;
        if shared.leases.held(scope) != Some(lease) {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        if shared
            .journal_revoked(Some(tx), caller.principal, caller.device)
            .await?
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        caller.probationary |= shared
            .probationary_at(Some(tx), caller.org, caller.principal)
            .await?;
        self.retention_policy = shared
            .journals
            .authority_at(Some(tx), scope, crate::retention_policy::key())
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        if let Some(bytes) = tx
            .get(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
            )
            .await?
        {
            self.retention_next = decode(&bytes)?;
        }
        Ok(())
    }

    /// Discover the authority dependencies under the fence, after deduplication and
    /// before charging a budget or changing any state. Repair and enrollment calls
    /// need their own writers. If any are needed, drop this transaction and repeat
    /// all fenced reads, including dedup, roster and the claim holder.
    async fn begin_acceptance(
        &mut self,
        lease: SequencerLease,
        caller: &mut Caller,
        dedup: rtk_proto::DedupKey,
        input: Accepting<'_>,
    ) -> BrokerResult<AcceptanceFence<P::Txn>> {
        let mut enrollment = EnrollmentChecks::new();
        let mut retry = false;
        let (txn, state, prior, now) = loop {
            let session = self.command_session.clone();
            rtk_env::failpoints::rendezvous("broker.send_fence").await;
            let mut tx = self.begin(lease).await?;
            let state = self.sync(&mut tx).await?;
            let now = self.now();
            rtk_env::failpoints::rendezvous("broker.checking_send_session").await;
            if let Some((closer, expires)) = &session
                && let Some(reason) = crate::session::ended(closer, *expires, self.shared.now())
            {
                return Err(BrokerError::refused(reason));
            }
            let prior = tx
                .get_dedup(dedup)
                .await?
                .map(|bytes| decode(&bytes))
                .transpose()?;
            // A prior acceptance of this authenticated sender's exact header remains final,
            // even after its device lost standing. No new write escapes the checks below.
            if prior.is_some() && matches!(input, Accepting::Membership(..)) {
                break (tx, state, prior, now);
            }
            self.member(caller)?;
            if matches!(input, Accepting::Membership(_, true)) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            if retry {
                self.recheck_acceptance(&mut tx, caller, lease).await?;
            }
            if prior.is_none()
                && let Some(only) = self.policy.only_thread
            {
                let thread = match input {
                    Accepting::Preview => only,
                    Accepting::Message(header) => header.thread,
                    Accepting::Membership(commit, _) => commit.header.statement.thread,
                };
                if thread != only {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
            }
            let journals = &self.shared.journals;
            // With no outstanding repair or enrollment call, the fenced
            // lookups below already have everything they need.
            if prior.is_some()
                || (self.shared.enrollment.is_none() && !journals.has_blocked_scope())
            {
                break (tx, state, prior, now);
            }
            let mut principals = BTreeSet::new();
            let mut devices = BTreeSet::new();
            match input {
                Accepting::Preview => {}
                Accepting::Membership(commit, _) => {
                    if commit.adds.is_empty()
                        && let [device] = commit.removes.as_slice()
                        && let Some(entry) = self.roster.members.get(device)
                    {
                        principals.insert(entry.principal);
                    }
                    for cert in &commit.adds {
                        let d = &cert.statement;
                        principals.insert(d.principal);
                        if commit
                            .removes
                            .contains(&self.roster.slot(d.principal, d.device))
                            && self
                                .roster
                                .member(d.principal, d.device)
                                .is_some_and(|entry| {
                                    entry.principal == d.principal && entry.key() == d.device_key
                                })
                        {
                            devices.insert((d.principal, d.device));
                        }
                    }
                }
                Accepting::Message(header) => {
                    let now = state.time(now);
                    if header.kind == Kind::Request
                        && let Audience::Principals(targets) = &header.audience
                    {
                        principals.extend(targets.iter().copied());
                    }
                    if header.wake_requested != WakeLevel::None
                        && !header.wake_targets.is_empty()
                        && !(caller.probationary && header.wake_targets.len() > 1)
                    {
                        let members = self.roster.principals();
                        principals.extend(header.wake_targets.intersection(&members).copied());
                    }
                    if let Some(change) = header.claimed_state_change
                        && !matches!(
                            change,
                            StateChange::CloseSpace
                                | StateChange::Subscription(_)
                                | StateChange::RevokeApproval
                                | StateChange::RoleChange
                                | StateChange::AuthorityChange
                        )
                    {
                        let request = header.subject_request();
                        let record: ClaimRecord = tx
                            .get(StateTable::Registers, claim_key(request))
                            .await?
                            .map(|b| decode(&b))
                            .transpose()?
                            .unwrap_or_default();
                        if let Some(claim) = record.claim
                            && let Some(holder) = self.roster.members.get(&claim.holder)
                        {
                            devices.insert((holder.principal, holder.certificate.statement.device));
                        }
                        if change == StateChange::Decline
                            && let Some(bytes) =
                                tx.get(StateTable::Registers, pool_key(request)).await?
                        {
                            let (_, pool): (MessageRef, BTreeSet<DeviceId>) = decode(&bytes)?;
                            for device in pool.difference(&record.declined) {
                                if *device != self.roster.slot(caller.principal, caller.device)
                                    && let Some(entry) = self.roster.members.get(device)
                                    && self.authorize_claim(entry.principal, now).is_ok()
                                {
                                    devices.insert((
                                        entry.principal,
                                        entry.certificate.statement.device,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            principals.extend(devices.iter().map(|&(p, _)| p));
            principals.retain(|p| journals.needs_repair(Scope::Principal(*p)));
            let need_enrollment = self.shared.enrollment.is_some()
                && devices.iter().any(|pair| !enrollment.contains_key(pair));
            if principals.is_empty() && !need_enrollment {
                break (tx, state, None, now);
            }
            drop(tx);
            self.command_session = session;
            retry = true;
            for principal in principals {
                journals.settle(Scope::Principal(principal)).await?;
            }
            if self.shared.enrollment.is_none() {
                continue;
            }
            // No earlier enrollment answer spans another repair wait.
            if self
                .shared
                .inactive(caller.principal, caller.device, Some(caller.org))
                .await?
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            enrollment.clear();
            for (principal, device) in devices {
                let org = if principal == caller.principal {
                    Some(caller.org)
                } else {
                    self.roster.members.get(&device).and_then(|member| {
                        let crate::wire::JournalAdmission::Admitted(receipt) =
                            member.journal_admission.as_ref()?
                        else {
                            return None;
                        };
                        Some(
                            receipt
                                .statement
                                .validation
                                .statement
                                .permission
                                .statement
                                .org,
                        )
                    })
                };
                enrollment.insert(
                    (principal, device),
                    self.shared.standing(principal, device, org).await?,
                );
            }
        };
        Ok(AcceptanceFence {
            txn,
            state,
            prior,
            enrollment,
            now,
        })
    }

    /// Enrollment was checked before this transaction. Re-read the monotonic
    /// revocation markers on the fenced connection even after a positive standing.
    async fn standing_at(
        &self,
        tx: &mut P::Txn,
        enrollment: &EnrollmentChecks,
        principal: PrincipalId,
        device: DeviceId,
    ) -> BrokerResult<Standing> {
        let standing = if self.shared.enrollment.is_some() {
            *enrollment
                .get(&(principal, device))
                .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?
        } else {
            Standing::Eligible
        };
        if standing == Standing::Inactive
            || self
                .shared
                .journal_revoked(Some(tx), principal, device)
                .await?
        {
            return Ok(Standing::Inactive);
        }
        Ok(standing)
    }

    /// Accept, deduplicate, schedule and fan out one application message (§10.1, §6.4).
    async fn send(
        &mut self,
        caller: Caller,
        message: SendMessage,
        proven_parent: Option<ParentAncestry>,
        bundled: bool,
        decision: Option<(crate::metadata::Decision, Box<Prepared>)>,
    ) -> BrokerResult<SendReply> {
        let context = rtk_env::log::Context::for_request(message.header.statement.request_id);
        context
            .scope(rtk_env::log::observe(
                rtk_env::log::Step::Message,
                None,
                self.send_inner(caller, message, proven_parent, bundled, decision),
            ))
            .await
    }

    async fn send_inner(
        &mut self,
        mut caller: Caller,
        message: SendMessage,
        proven_parent: Option<ParentAncestry>,
        bundled: bool,
        decision: Option<(crate::metadata::Decision, Box<Prepared>)>,
    ) -> BrokerResult<SendReply> {
        self.member_write(&caller).await?;
        let header = message.header.statement.clone();
        let digest = message.header.digest()?;
        if self.state.gap.is_some()
            && let Some(accepted) = self.taken_before(&caller, &header, digest).await?
        {
            return Ok(SendReply::Accepted(Box::new(accepted)));
        }
        let lease = self.writable().await?;
        let shared = self.shared.clone();
        rtk_env::log::link(Some(header.request_id), None, None);
        let (epoch, body) = self.read_content(&caller, &message).await?;
        let key = SendKey {
            sender_device: self.roster.slot(caller.principal, caller.device),
            space: self.space,
            request: header.request_id,
            idempotency_key: header.idempotency_key,
        };
        let dedup = send_dedup_key(&key)?;
        // Serialize the cut with physical deletion, including the interval
        // between assigning the sequencing time and committing the change.
        let has_files = header.file_commitment.is_some();
        let scope = Scope::Space(self.space);
        let applied = if has_files && decision.is_some() {
            shared.journals.require_serving()?;
            Some(
                shared
                    .journals
                    .primary
                    .applied_head(JournalKind::Authority, scope)
                    .await?,
            )
        } else {
            None
        };
        let blob_guard = if decision.is_some()
            && (has_files
                || matches!(
                    header.claimed_state_change,
                    Some(StateChange::RaiseRetentionFloor(_))
                )) {
            Some(shared.blobs.deadlines(self.space).lock_owned().await)
        } else {
            None
        };
        let input = if decision.is_some() {
            Accepting::Message(&header)
        } else {
            Accepting::Preview
        };
        let AcceptanceFence {
            mut txn,
            mut state,
            prior,
            enrollment,
            now,
        } = self
            .begin_acceptance(lease, &mut caller, dedup, input)
            .await?;
        if let Some(prior) = prior {
            drop(txn);
            if prior.header_digest != digest {
                return Err(BrokerError::refused(Outcome::HeaderMismatch));
            }
            return self
                .accepted(prior.seq, true)
                .await
                .map(|accepted| SendReply::Accepted(Box::new(accepted)));
        }
        let Some((policy_decision, mut prepared)) = decision else {
            // Release both the actor and its writer while the caller runs
            // the guest. The commit pass repeats all checks under the fence.
            return Ok(SendReply::Preview);
        };
        if !Arc::ptr_eq(&prepared.roster, &self.roster) || prepared.latest_join > state.next_seq {
            return Ok(SendReply::Changed(Box::new(message)));
        }
        rtk_env::failpoints::rendezvous("broker.send_admitted").await;
        // All checks, leases, wake decisions and the signed annotation use this cut.
        let before_send = state;
        let now = state.stamp(now);
        // Another holder can have scheduled an earlier burn since our last send.
        self.retention_next = txn
            .get(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
            )
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?
            .unwrap_or(Some(Timestamp::UNIX_EPOCH));
        let mut retention_next = self.retention_deadline(&header, now)?;
        if (header.kind.never_wakes() && header.wake_requested != WakeLevel::None)
            || (header.kind == Kind::Reaction && header.claimed_state_change.is_some())
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Delivery,
                "inbox-only message requested a wake or reaction claimed a state change",
                space = self.space,
                outcome = Outcome::HeaderMismatch
            );
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        if header.kind == Kind::Reaction
            && !self.shared.limiter.allow_identity(
                "reaction.send",
                &caller,
                self.shared.rates.reactions,
                &self.shared.rates,
                now,
            )
        {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        if let Some(limit) = policy_decision.per_minute {
            crate::metadata::debit(&mut txn, caller.principal, now, limit).await?;
        }
        // A downgrade cannot turn a lost acceptance into a definite refusal.
        if header.effect_class == Some(EffectClass::E1) || header.budget_claim.is_some() {
            txn.require_e1().await?;
        }
        self.require_open_at(&mut txn).await?;
        crate::mls::check_epoch(epoch, state.epoch)?;
        if header.policy_generation != self.policy.generation {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        let accepted_at = now;
        if has_files != message.file_instruction.is_some() {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        let closing = header.claimed_state_change == Some(StateChange::CloseSpace);
        let withdrawal = header.claimed_state_change == Some(StateChange::RevokeApproval);
        let authority_change = matches!(
            header.claimed_state_change,
            Some(StateChange::RoleChange | StateChange::AuthorityChange)
        );
        if (authority_change || withdrawal)
            && (header.op_class != OpClass::Control
                || (withdrawal && has_files)
                || header.wake_requested != WakeLevel::None
                || !header.wake_targets.is_empty()
                || header.retention_class.ceiling().is_some())
        {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        if header.kind != Kind::Reaction
            && !closing
            && !withdrawal
            && self
                .floor
                .as_ref()
                .is_some_and(|floor| !floor.allows(caller.principal, now))
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        // A withdrawal repeats the approval and must retain its restricted audience.
        if (closing || authority_change || withdrawal)
            && (header.kind != Kind::Control
                || (!withdrawal && header.audience != rtk_proto::Audience::ThreadSubscribers)
                || header.budget_claim.is_some()
                || header.burn_class != Default::default())
        {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        if closing && !self.policy.may_close(caller.principal, now) {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if let Some(StateChange::RaiseRetentionFloor(_)) = header.claimed_state_change {
            if header.kind != Kind::Control
                || header.op_class != OpClass::Control
                || header.audience != Audience::ThreadSubscribers
                || header.burn_class != Default::default()
                || header.retention_class.ceiling().is_some()
            {
                // Every member takes one that names its own end for void, and nobody would show the
                // hold (`docs/notes/newcomer-state.md`).
                return Err(BrokerError::refused(Outcome::HeaderMismatch));
            }
            if !holds(&self.rights_at(caller.principal, now), rights::ADMIN) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        let role_rights = self.rights_at(caller.principal, now);
        let registry = &shared.registry;
        if let Some(guest) = self.guest(caller.principal) {
            // A guest's `send` is for the threads its link names (§13.5).
            if !rtk_policy::guest_may_send(&guest.threads, &header.kind, header.thread)
                || header.claimed_state_change.is_some()
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        } else if matches!(
            header.claimed_state_change,
            Some(StateChange::Subscription(_))
        ) {
            if !holds(&role_rights, rights::READ) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        } else {
            let op = if header.kind == Kind::Reaction {
                "reaction.send"
            } else {
                "send"
            };
            authorize(
                registry,
                caller.principal,
                &role_rights,
                op,
                self.space,
                None,
                now,
            )?;
        }
        // A proxy is a member with send in its own right. Its signed endorsement of
        // the delegate's Biscuit restricts that right, even on a delayed or relayed send.
        // Do this after dedup, at the same fenced time as the other acceptance checks.
        if header.kind == Kind::Text
            && let Some(proof) = header.capability_ref.clone()
        {
            let operation = rtk_policy::OperationRequest {
                space: Some(self.space),
                thread: Some(header.thread),
                wake_requested: header.wake_requested,
                ..rtk_policy::OperationRequest::new("send", Vec::new())
            };
            let audience = format!("space:{}", self.space.to_bare_string());
            run_compute(&shared, move || {
                let denied = || BrokerError::refused(Outcome::PolicyDenied);
                let (root, holder, capability): crate::wire::ProxySend =
                    rtk_codec::from_slice(&proof.0).map_err(|_| denied())?;
                let token =
                    rtk_policy::CapabilityToken::from_bytes(capability.0).map_err(|_| denied())?;
                let verified = rtk_policy::verify_capability(
                    &crate::policy::registry(),
                    &token,
                    root,
                    now,
                    &operation,
                    &audience,
                    holder,
                    &[],
                    now,
                )
                .map_err(|_| denied())?;
                if verified.issued_at > now || verified.expires <= now {
                    return Err(denied());
                }
                Ok(())
            })
            .await?;
        }
        if let Some(claim) = &header.budget_claim {
            if self.policy.spend_through < state.spend_after {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Policy,
                    "sealed authority change awaits spending rights projection",
                    space = self.space,
                    outcome = Outcome::PolicyInputStale
                );
                return Err(BrokerError::refused(Outcome::PolicyInputStale));
            }
            authorize(
                registry,
                caller.principal,
                &role_rights,
                "spend",
                self.space,
                Some(claim.ledger.clone()),
                now,
            )?;
            let slice = self
                .policy
                .budgets
                .get(&claim.ledger)
                .ok_or_else(|| BrokerError::refused(Outcome::BudgetDenied))?;
            crate::budget::reserve(
                &mut txn,
                slice,
                &header,
                caller.principal,
                now,
                self.shared.trace.get().map(Arc::as_ref),
            )
            .await?;
        }
        if header.kind == Kind::Request {
            self.check_request(&mut txn, &caller, &header, &role_rights, now, proven_parent)
                .await?;
        }
        if header.kind == Kind::Progress {
            if let Some(change) = header.claimed_state_change {
                if !change.is_progress() {
                    return Err(BrokerError::refused(Outcome::HeaderMismatch));
                }
                // apply_claim below fences the transition itself.
            } else {
                let slot = self.roster.slot(caller.principal, caller.device);
                let key = claim_key(header.subject_request());
                let live = txn
                    .get(StateTable::Registers, key)
                    .await?
                    .map(|bytes| decode::<ClaimRecord>(&bytes))
                    .transpose()?
                    .filter(|record| record.closed_at.is_none())
                    .and_then(|record| record.claim)
                    .is_some_and(|claim| claim.accepts(slot, header.claim_generation, now));
                if !live {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Delivery,
                        "progress without renewal requires the current claim",
                        space = self.space,
                        outcome = Outcome::Fenced
                    );
                    return Err(BrokerError::refused(Outcome::Fenced));
                }
                // A live lease does not preserve a withdrawn right (§6.9, §12.2).
                self.authorize_claim(caller.principal, now)?;
            }
        }
        let ClaimChange {
            closed,
            exhaustion,
            closed_external,
        } = if let Some(change) = header.claimed_state_change
            && !closing
            && !matches!(
                change,
                StateChange::RoleChange
                    | StateChange::Subscription(_)
                    | StateChange::RevokeApproval
                    | StateChange::RaiseRetentionFloor(_)
                    | StateChange::FollowBurn { .. }
                    | StateChange::AuthorityChange
                    | StateChange::Submit(_)
            ) {
            self.apply_claim(&mut txn, &caller, &header, change, now, &enrollment)
                .await?
        } else {
            ClaimChange::default()
        };
        if self
            .track_request(&mut txn, &caller, &header, digest, now, closed)
            .await?
        {
            retention_next = Some(now);
        }
        self.check_dispatch_consent(&mut txn, &caller, &header, now)
            .await?;
        let unfollowed = prepared
            .subscriptions(&mut txn, &header, key.sender_device)
            .await?;
        // File transport has unbounded latency (§5.1). Keep the signed header intact,
        // but never spend a budget, join a wake or issue a grant for a bundled send.
        let (grants, joins, wake, pending_wakes) = if bundled {
            WakeRequest::new(header.wake_requested, header.wake_targets.iter().copied())?;
            (BTreeMap::new(), BTreeMap::new(), None, None)
        } else {
            self.grant_wakes(
                &caller,
                &header,
                &unfollowed,
                &role_rights,
                &mut txn,
                accepted_at,
                policy_decision.wake_ceiling.unwrap_or(WakeLevel::Interrupt),
            )
            .await?
        };
        let request = SendRequest {
            sender_device: self.roster.slot(caller.principal, caller.device),
            space: self.space,
            request: header.request_id,
            idempotency_key: header.idempotency_key,
            generation: lease.generation,
            holder: holder_device(lease),
            header_digest: digest,
        };
        let mut machine = self.machine(lease, state.next_seq)?;
        let sequencer_decision = self.accept(&machine, now, &request)?;
        let acceptance = match sequencer_decision {
            SequencerDecision::Accepted(acceptance) => acceptance,
            SequencerDecision::Deduplicated(prior) => {
                drop(txn);
                return self
                    .accepted(prior.seq, true)
                    .await
                    .map(|accepted| SendReply::Accepted(Box::new(accepted)));
            }
            SequencerDecision::Overloaded { retry_after, .. } => {
                return Err(BrokerError::Overloaded { retry_after });
            }
        };
        let link =
            advance_sender(&mut txn, state.next_seq, &message.header, key.sender_device).await?;
        let mut next = state;
        next.retention_changed()?;
        if withdrawal {
            next.approval_revocation = Some(acceptance.seq);
        }
        if let Some(applied) = applied {
            let head = shared.journals.authority.head(scope).await?;
            if head.position != applied.position || head.hash != applied.hash {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            let reader = Recipient {
                slot: key.sender_device,
                device: caller.device,
                principal: caller.principal,
                joined_at: self.member(&caller)?.joined_at,
                until: None,
            };
            if closing {
                return Err(BrokerError::refused(Outcome::HeaderMismatch));
            }
            let dir = shared.blobs.dir.clone();
            let broker = shared.broker_id();
            let attempt = message.clone();
            let sender = caller.key;
            let uses = run_compute(&shared, move || {
                crate::sequencer_key::open(
                    &dir,
                    broker,
                    lease.generation,
                    &attempt,
                    &sender,
                    accepted_at,
                )
            })
            .await?;
            let envelope =
                retention::retention_envelope(&header, self.retention_policy, state.pending_floor);
            shared
                .blobs
                .bind(
                    &mut txn,
                    &message,
                    accepted_at,
                    (acceptance.seq, reader),
                    envelope.retention,
                    &uses,
                )
                .await?;
        }
        if let Some(StateChange::RaiseRetentionFloor(floor)) = header.claimed_state_change {
            let key = crate::blob::floors_key();
            let mut changes: rtk_retention::policy::AttachmentFloors = txn
                .get(StateTable::Registers, key)
                .await?
                .as_deref()
                .map(decode)
                .transpose()?
                .unwrap_or_default();
            let raised = state.pending_floor.map_or(floor, |(_, old)| old.max(floor));
            changes.record(
                accepted_at,
                self.retention_policy
                    .map_or(raised, |(_, policy)| raised.max(policy.floor())),
            );
            txn.put(StateTable::Registers, key, encode(&changes)?)
                .await?;
            next.pending_floor = Some((acceptance.seq, raised));
        }
        let control =
            (header.op_class == OpClass::Control).then(|| rtk_proto::custody::ControlMark {
                seq: acceptance.seq,
                at: accepted_at,
                sender: caller.principal,
                header: message.header.clone(),
            });
        let record = LogRecord::Message(MessageRecord {
            author: Some(caller.principal),
            sender_slot: (key.sender_device != caller.device).then_some(key.sender_device),
            proven_parent: proven_parent.map(|parent| (parent.digest, parent.hop_count)),
            request_hop_limit: (header.kind == rtk_types::Kind::Request)
                .then(|| self.request_hop_limit()),
            claim_exhausted: exhaustion.is_some(),
            header: message.header,
            mls: message.mls,
            accepted_at,
            epoch,
            wake_window: pending_wakes
                .as_ref()
                .and_then(|pending| pending.budgets.sender_window(caller.principal)),
            grants,
            joins,
            wake,
            post: None,
            link: Some(link),
        });
        let item = txn.append_ciphertext(dedup, record.encode()?).await?;
        if item.seq != acceptance.seq {
            return Err(BrokerError::Failed(
                "store sequence diverged from the sequencer",
            ));
        }
        if header.kind == Kind::Request {
            // The audience is fixed when sequenced. A later joiner cannot take old work.
            let eligible = ClaimCoordinator::pool(
                &header.audience,
                self.roster
                    .members
                    .iter()
                    .map(|(device, member)| (*device, member.principal)),
                |principal| {
                    !unfollowed.contains(&principal) && self.authorize_claim(principal, now).is_ok()
                },
            );
            let reference = MessageRef {
                space: self.space,
                seq: acceptance.seq,
                header_digest: digest,
            };
            txn.put(
                StateTable::Registers,
                pool_key(header.request_id),
                encode(&(reference, eligible))?,
            )
            .await?;
        }
        if let Some(body) = &body {
            let message = crate::posts::Sequenced {
                seq: acceptance.seq,
                digest,
                author: caller.principal,
                header: &header,
            };
            crate::posts::sequenced(&mut txn, message, body).await?;
        }
        next.next_seq = Seq(acceptance.seq.0 + 1);
        if pending_wakes.is_some() {
            next.wake_seq = Some(acceptance.seq);
        }
        if header.op_class == OpClass::Control
            && self.guest(caller.principal).is_none()
            && self.policy.may_change_authority(caller.principal)
        {
            let changes = AuthorityChanges::then(state.changes, acceptance.seq, key.sender_device);
            next.changes = Some(changes);
            if authority_change && !self.policy.budgets.is_empty() {
                next.spend_after = Some(acceptance.seq);
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Policy,
                    "paused budget admission until sealed authority is projected",
                    space = self.space,
                    seq = acceptance.seq
                );
            }
        }
        if let Some(mark) = control {
            let last = state.controls.unwrap_or(Seq(0));
            txn.put(
                StateTable::Registers,
                next_control_key(last),
                encode(&acceptance.seq)?,
            )
            .await?;
            let entry = ControlEntry {
                mark,
                previous: state.controls,
            };
            txn.put(
                StateTable::Registers,
                control_key(acceptance.seq),
                encode(&entry)?,
            )
            .await?;
            next.controls = Some(acceptance.seq);
        }
        txn.put(StateTable::Registers, space_state_key(), encode(&next)?)
            .await?;
        let closure = closing.then_some(Closure {
            statement: digest,
            at: accepted_at,
        });
        if closing {
            retention_next = Some(now);
        }
        if retention_next != self.retention_next {
            txn.put(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
                encode(&retention_next)?,
            )
            .await?;
        }
        if let Some(pending) = &pending_wakes {
            let history = rtk_wake::WakeHistory::capture(
                &pending.budgets,
                &pending.coalescer,
                &pending.cycles,
                accepted_at,
            );
            txn.put(StateTable::Registers, wake_history_key(), encode(&history)?)
                .await?;
        }
        if let Some(action) = message.audit {
            let expected = match action {
                rtk_proto::SendAudit::GrantIssued => Kind::Control,
                rtk_proto::SendAudit::Declassified => Kind::External,
            };
            // A copy that ends with its original says so in its header (§8.5).
            let claims_more = !matches!(
                (action, &header.claimed_state_change),
                (_, None)
                    | (
                        rtk_proto::SendAudit::Declassified,
                        Some(StateChange::FollowBurn { .. })
                    )
            );
            if header.kind != expected || claims_more {
                return Err(BrokerError::refused(Outcome::HeaderMismatch));
            }
            let target = MessageRef {
                space: self.space,
                seq: acceptance.seq,
                header_digest: digest,
            };
            rtk_store::audit::Observation {
                action: rtk_store::audit::Action::Reported(target, action),
                actor: caller.device,
                at: accepted_at,
                generation: lease.generation,
            }
            .record(&mut txn)
            .await?;
        }
        txn.put_dedup(dedup, encode(&acceptance)?).await?;
        if header.kind == Kind::Control {
            txn.put(
                StateTable::Registers,
                grant_head_key(),
                encode(&acceptance.seq)?,
            )
            .await?;
        }
        txn.put(
            StateTable::Registers,
            crate::delivery_outcome::candidates_key(acceptance.seq),
            prepared.candidates,
        )
        .await?;
        txn.put(
            StateTable::Registers,
            crate::delivery_outcome::audience_key(acceptance.seq),
            prepared.audience,
        )
        .await?;
        let recipients = self
            .queue_devices(&mut txn, acceptance.seq, prepared.recipients)
            .await?;
        machine.commit(request, &sequencer_decision)?;
        rtk_env::failpoint!("broker.before_send_commit")
            .map_err(|_| BrokerError::refused(Outcome::Failed))?;
        if closing || authority_change || withdrawal {
            // Staging fixes the sequence and applies queue limits. Only the journal may
            // commit this control, before the sender or any member hears of it.
            let event = crate::closure::prepare(
                &mut txn,
                crate::closure::Prepared {
                    closed: closure,
                    item,
                    recipients,
                    acknowledgement: encode(&acceptance)?,
                    next,
                },
                policy_decision.per_minute.map(|_| caller.principal),
            )
            .await?;
            drop(txn);
            shared
                .journals
                .commit_authority(lease, &event, move |tx| {
                    Box::pin(async move {
                        use rtk_store::{ApplyTxn, StoreError};
                        let state = tx
                            .get_sequenced(StateTable::Registers, space_state_key())
                            .await?;
                        if state
                            .as_deref()
                            .map(decode::<SpaceState>)
                            .transpose()
                            .map_err(crate::journal::store_invalid)?
                            != Some(before_send)
                            || tx
                                .get_sequenced(StateTable::Registers, crate::closure::key())
                                .await?
                                .is_some()
                        {
                            return Err(StoreError::Refused(Outcome::PolicyInputStale));
                        }
                        Ok(())
                    })
                })
                .await?;
        } else if let Err(error) = txn.commit().await {
            if matches!(error, rtk_store::StoreError::CommitUnknown) {
                let has_pending = pending_wakes.is_some();
                self.unresolved = pending_wakes.map(|pending| (dedup, acceptance, pending));
                if self.unresolved.is_some()
                    && let Ok(mut probe) =
                        shared.journals.primary.sequenced(self.space, lease).await
                {
                    // If the store is still unavailable, sync retries under the
                    // next writer's fence before making another decision.
                    if let Err(error) = self.resolve_wakes(&mut probe).await {
                        note!(
                            Warn,
                            Step::Storage,
                            "whether a message was stored is still unknown; the next read resolves it",
                            space = self.space,
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                    }
                }
                // Non-wake sends have no pending state. A failed probe gets
                // another notification when the next fenced read resolves it.
                if self.unresolved.is_some() || !has_pending {
                    let _ = self.fanout.send(Fanout::CatchUp).await;
                }
            }
            // An ambiguous commit may already have persisted an earlier deadline. If
            // recovery also fails, force a scan rather than retaining the stale cache.
            self.retention_next = Some(now);
            match retention::stored_deadline(&shared, self.space).await {
                Ok(next) => self.retention_next = next,
                Err(error) => retention::retry(&shared, self.space, &error),
            }
            return Err(error.into());
        }
        drop(blob_guard);
        if let Some(pending) = pending_wakes {
            self.install_wakes(acceptance.seq, pending);
        }
        if let Some(request) = closed_external {
            // The closure is already durable. Failure here only makes restore more
            // conservative, and cannot turn an accepted message into a refusal.
            if let Err(error) = self.observe_closure(lease, request).await {
                note!(
                    Warn,
                    Step::Journal,
                    "a closed request is not noted in the evidence journal; a restore reopens it",
                    space = self.space,
                    request,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
        if let Some((sender, denial)) = exhaustion
            && let Some(owner) = self.roster.members.get(&sender)
        {
            self.shared.hub.send(
                (owner.principal, owner.certificate.statement.device),
                &Frame::wrap(0, &denial)?,
            );
        }
        self.retention_next = retention_next;
        if closure.is_some() {
            self.closure = closure;
            self.list();
        }
        if rtk_env::failpoint!("broker.after_send_commit").is_err() {
            let _ = self.fanout.send(Fanout::CatchUp).await;
            return Err(BrokerError::refused(Outcome::OutcomeUnknown {
                reason: None,
            }));
        }
        self.state = next;
        // The audit driver replays this durable header (or its burn proof) by stable
        // source identity. Its separate storage cannot turn an accepted send into a failure.
        self.backlog.push_back(StoredAcceptance {
            key,
            accepted: acceptance,
            scheduled: true,
        });
        self.ping_offline(&record, now);
        let reply = self.accepted_from(acceptance.seq, lease.generation, &record, false);
        self.route(
            acceptance.seq,
            lease.generation,
            record,
            policy_decision.cursor_unwoken,
        )
        .await;
        reply.map(|accepted| SendReply::Accepted(Box::new(accepted)))
    }

    /// Read as much of a message's content as its form lets the broker read: the epoch it was
    /// written in, and its body where it travels in the clear. Which form it has to have is the
    /// space's policy and the header's kind to say, never the content; one in the other form is
    /// refused.
    async fn read_content(
        &self,
        caller: &Caller,
        message: &SendMessage,
    ) -> BrokerResult<(u64, Option<rtk_proto::SealedBody>)> {
        if self.policy.reads(&message.header.statement.kind) {
            let key = caller.key;
            let message = message.clone();
            return run_compute(&self.shared, move || {
                let clear = rtk_proto::ClearMessage::decode(&message.mls)?;
                let body = clear.open(&message.header, &key)?;
                Ok((clear.epoch(), Some(body)))
            })
            .await;
        }
        let envelope = if message.header.binds_ciphertext() {
            let (key, header, frame) = (caller.key, message.header.clone(), message.mls.clone());
            run_compute(&self.shared, move || {
                let content = header.verify_frame(&key, &frame)?;
                crate::session::envelope_of(&header, content)
            })
            .await?
        } else {
            crate::session::envelope_of(&message.header, &message.mls)?
        };
        if envelope.content_type == ContentType::Commit {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        Ok((envelope.epoch, None))
    }

    async fn settle_budget(
        &mut self,
        caller: Caller,
        mut settle: crate::wire::BudgetSettle,
    ) -> BrokerResult<crate::wire::BudgetSettled> {
        // Keep the original operation digest and replay layout. The journal
        // binds consumption separately and retries may advance their cursor.
        let (approvals, approvals_through) = match settle.approvals.take() {
            Some(checked) => (Some(checked.digests), checked.approvals_through),
            None => (None, None),
        };
        if approvals
            .as_ref()
            .is_some_and(|a| a.is_empty() || a.len() > 32)
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Delivery,
                "settlement needs between one and 32 approval digests",
                space = self.space
            );
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        self.member_write(&caller).await?;
        let lease = self.writable().await?;
        let shared = self.shared.clone();
        let now = self.now();
        let mut tx = self.begin(lease).await?;
        let mut state = self.sync(&mut tx).await?;
        self.member(&caller)?;
        let role_rights = self.rights_at(caller.principal, now);
        authorize(
            &shared.registry,
            caller.principal,
            &role_rights,
            "spend",
            self.space,
            Some(settle.ledger.clone()),
            now,
        )?;
        let key = state_key(
            "budget-settlement",
            &encode(&(caller.device, settle.idempotency_key))?,
        );
        let digest = rtk_proto::tagged_digest("ratatoskr.broker.budget-settlement", &settle)?;
        if let Some(bytes) = tx.get_dedup(key).await? {
            let (prior, mut result): ([u8; 32], crate::wire::BudgetSettled) = decode(&bytes)?;
            if prior != digest {
                return Err(BrokerError::refused(Outcome::HeaderMismatch));
            }
            drop(tx);
            if let Some(expected) = &approvals {
                let prior = shared
                    .journals
                    .primary
                    .state(
                        JournalKind::Evidence,
                        Scope::Space(self.space),
                        crate::e1::approvals_key(key),
                    )
                    .await?;
                if prior != Some(encode(expected)?) {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
            }
            result.deduplicated = true;
            return Ok(result);
        }
        // Only a new settlement needs today's E1 guarantee.
        tx.require_e1().await?;
        let before_state = encode(&state)?;
        let before_ledger = tx
            .get(StateTable::LedgerSlices, crate::budget::key(&settle.ledger))
            .await?;
        if let Some(approvals) = &approvals {
            // commit_e1 compares this exact state again under the journal fence.
            state.check_approvals_through(approvals_through)?;
            let keys: Vec<_> = approvals
                .iter()
                .map(|approval| state_key("approval", &approval.0))
                .collect();
            if tx
                .journal_values(JournalKind::Evidence, Scope::Space(self.space), &keys)
                .await?
                .iter()
                .any(Option::is_some)
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        let slice = self
            .policy
            .budgets
            .get(&settle.ledger)
            .ok_or_else(|| BrokerError::refused(Outcome::BudgetDenied))?;
        let (reserved, settled, disputed) = crate::budget::settle(
            &mut tx,
            slice,
            &settle.ledger,
            settle.request,
            caller.principal,
            &settle.settlement,
            shared.trace.get().map(|sink| (sink.as_ref(), now)),
        )
        .await?;
        let record = LogRecord::Notice(NoticeRecord {
            legacy_encoding: false,
            accepted_at: state.stamp(now),
            epoch: state.epoch,
            burn_proof: None,
            notice: Notice::BudgetSettled {
                request: settle.request,
                ledger: settle.ledger.clone(),
                settlement: settle.settlement.clone(),
            },
        });
        let item = tx.append_ciphertext(key, record.encode()?).await?;
        state.next_seq = Seq(item.seq.0 + 1);
        let result = crate::wire::BudgetSettled {
            seq: item.seq,
            reserved,
            settled,
            disputed,
            deduplicated: false,
        };
        tx.put(StateTable::Registers, space_state_key(), encode(&state)?)
            .await?;
        tx.put_dedup(key, encode(&(digest, &result))?).await?;
        let recipients = self
            .queue_pointers(&mut tx, &record, item.seq, caller.device)
            .await?;
        if approvals.is_none() {
            tx.commit().await?;
            self.state = state;
            self.publish(item.seq, item.generation, record).await;
            return Ok(result);
        }
        let ledger = tx
            .get(StateTable::LedgerSlices, crate::budget::key(&settle.ledger))
            .await?
            .ok_or_else(BrokerError::not_found)?;
        let settled_key = crate::budget::settled_key(&settle.ledger, settle.request);
        let settled = tx
            .get(StateTable::LedgerSlices, settled_key)
            .await?
            .map(|value| (settled_key, value));
        // Preparation is rolled back. Re-read its inputs under the journal apply fence before
        // appending; only that append commits the operation and its approval consumptions.
        drop(tx);
        let committed = shared
            .journals
            .commit_e1(
                lease,
                crate::e1::Record {
                    operation: settle,
                    item: item.clone(),
                    acknowledgement: encode(&(digest, &result))?,
                    recipients,
                    state_key: space_state_key(),
                    state: encode(&state)?,
                    ledger,
                    settled,
                    approvals: approvals.unwrap_or_default(),
                    at: now,
                },
                before_state,
                before_ledger,
            )
            .await;
        let committed = committed?;
        if let rtk_store::AppendOutcome::Deduplicated(entry) = committed {
            let prior: crate::e1::Envelope = decode(entry.body())?;
            let (_, mut result): ([u8; 32], crate::wire::BudgetSettled) =
                decode(&prior.e1.acknowledgement)?;
            result.deduplicated = true;
            return Ok(result);
        }
        self.state = state;
        self.publish(item.seq, item.generation, record).await;
        Ok(result)
    }

    /// The `send.accepted` result for the item at `seq`, re-derived from the stored record.
    /// What a closed space took of `caller` before its gap (§19): sending it again asks for nothing
    /// new, and the log members hold already answers it.
    async fn taken_before(
        &mut self,
        caller: &Caller,
        header: &rtk_proto::PublicHeader,
        digest: rtk_types::HeaderDigest,
    ) -> BrokerResult<Option<SendAccepted>> {
        let lease = self.decidable().await?;
        let dedup = send_dedup_key(&SendKey {
            sender_device: self.roster.slot(caller.principal, caller.device),
            space: self.space,
            request: header.request_id,
            idempotency_key: header.idempotency_key,
        })?;
        let mut tx = self.begin(lease).await?;
        self.sync(&mut tx).await?;
        let prior: Option<Acceptance> = tx
            .get_dedup(dedup)
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        drop(tx);
        let Some(prior) = prior else {
            return Ok(None);
        };
        self.undisputed(prior.seq)?;
        if prior.header_digest != digest {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        self.accepted(prior.seq, true).await.map(Some)
    }

    async fn accepted(&self, seq: Seq, deduplicated: bool) -> BrokerResult<SendAccepted> {
        let items = self
            .shared
            .journals
            .primary
            .read_space_from(self.space, seq, 1)
            .await?;
        let item = items
            .into_iter()
            .find(|item| item.seq == seq)
            .ok_or(BrokerError::refused(Outcome::BurnedBeforeDelivery))?;
        let record = LogRecord::decode(&item.ciphertext)?;
        self.accepted_from(seq, item.generation, &record, deduplicated)
    }

    fn accepted_from(
        &self,
        seq: Seq,
        generation: Generation,
        record: &LogRecord,
        deduplicated: bool,
    ) -> BrokerResult<SendAccepted> {
        let signer = self.shared.signer();
        let (wake, sender_view) = match record {
            // The lowest over everybody the sender asked to wake: a target that was denied has
            // no grant, and counts as none.
            LogRecord::Message(m) => (
                m.wake.clone(),
                m.header
                    .statement
                    .wake_targets
                    .iter()
                    .map(|target| {
                        m.grants
                            .get(target)
                            .or_else(|| m.joins.get(target))
                            .copied()
                            .unwrap_or(WakeLevel::None)
                    })
                    .min()
                    .unwrap_or(WakeLevel::None),
            ),
            _ => (None, WakeLevel::None),
        };
        let annotation = signer.annotation(self.space, seq, generation, record, sender_view)?;
        let receipt = signer.accepted_receipt(
            MessageRef {
                space: self.space,
                seq,
                header_digest: record.digest()?,
            },
            record.accepted_at(),
        )?;
        Ok(SendAccepted {
            receipt,
            annotation,
            wake,
            deduplicated,
        })
    }

    /// What `caller` may read of this space at the broker: anyone, a transparent space from where
    /// it became Listed; a member, any transparent space from where it joined (§7.3), or from
    /// there if that is earlier. Every other space, existing or not, gets the uniform not-found.
    async fn reading(&self, caller: Option<&Caller>) -> BrokerResult<crate::posts::Reading> {
        if !self.exists() || self.policy.confidentiality != rtk_types::Confidentiality::Transparent
        {
            return Err(BrokerError::not_found());
        }
        let listed = self.policy.visibility == Discoverability::Listed;
        let mut member = None;
        if let Some(caller) = caller
            // One that left still catches up to where it left, and searches no more.
            && let Ok(entry) = self.reader(caller, self.state.next_seq).await
            && holds(&self.rights_of(entry.principal), rights::READ)
            && !self
                .shared
                .caller_revoked(caller)
                .await?
        {
            member = Some(entry);
        }
        let public = if listed {
            let since = crate::posts::public_since(&self.shared.journals.primary, self.space);
            Some(since.await?.unwrap_or(self.state.next_seq))
        } else {
            None
        };
        let joined = member.map(|entry| entry.joined_at);
        let since = joined
            .into_iter()
            .chain(public)
            .min()
            .ok_or_else(BrokerError::not_found)?;
        Ok(crate::posts::Reading {
            listed,
            card: self.policy.card.clone().filter(|_| {
                !self
                    .shared
                    .directory
                    .suppresses(rtk_proto::CardSubject::Space(self.space))
            }),
            member: member.map(|entry| entry.principal),
            since,
            next: self.state.next_seq,
        })
    }

    /// The operator's moderation of what the broker shows of a transparent space. Everyone else,
    /// and a post that is not there, gets the uniform not-found.
    async fn moderate_post(
        &mut self,
        caller: &Caller,
        moderation: crate::wire::PostModeration,
    ) -> BrokerResult<()> {
        self.shared.journals.require_not_fail_closed()?;
        if !self.exists()
            || self.policy.confidentiality != rtk_types::Confidentiality::Transparent
            || !self.shared.moderators.contains(&caller.principal)
            || self.shared.caller_revoked(caller).await?
        {
            return Err(BrokerError::not_found());
        }
        let lease = self.writable().await?;
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        crate::posts::moderate(&mut txn, moderation.post, moderation.hidden).await?;
        txn.commit().await?;
        note!(
            Info,
            Step::Operator,
            "a moderator changed what this broker shows",
            space = self.space,
            seq = moderation.post.seq,
            moderator = caller.principal,
            hidden = moderation.hidden
        );
        Ok(())
    }

    fn request_hop_limit(&self) -> u32 {
        self.policy.max_hops.min(self.shared.limits.max_hops)
    }

    /// Check a request's ancestry and hop count against the broker's request records (§6.4) and
    /// record it for its children. Cross-broker parents need signed ancestry receipts, which
    /// federation carries; a parent unknown here is refused.
    async fn check_request(
        &mut self,
        txn: &mut P::Txn,
        caller: &Caller,
        header: &rtk_proto::PublicHeader,
        role_rights: &BTreeSet<rtk_policy::Right>,
        now: Timestamp,
        proven_parent: Option<ParentAncestry>,
    ) -> BrokerResult<()> {
        if txn
            .get(StateTable::Registers, request_key(header.request_id))
            .await?
            .is_some()
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let parent = match header.parent_request {
            None => None,
            Some(parent) => match txn.get(StateTable::Registers, request_key(parent)).await? {
                Some(_) if proven_parent.is_some() => {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                Some(bytes) => {
                    let record: RequestRecord = decode(&bytes)?;
                    Some(ParentAncestry {
                        request: parent,
                        digest: record.digest,
                        hop_count: record.hop_count,
                    })
                }
                // A parent another broker sequenced counts only with its proof (§6.4).
                None => match proven_parent {
                    Some(proven) if proven.request == parent => Some(proven),
                    _ => return Err(BrokerError::refused(Outcome::PolicyDenied)),
                },
            },
        };
        let root_authorized = parent.is_some()
            || authorize(
                &self.shared.registry,
                caller.principal,
                role_rights,
                rights::REQUEST_ROOT,
                self.space,
                None,
                now,
            )
            .is_ok();
        let max_hops = self.request_hop_limit();
        validate_header_ancestry(header, parent, root_authorized, max_hops)?;
        // §19 restore must also find requests first claimed *after* the backup.
        // Generation zero records eligibility only. The coordinator allocates from one.
        if let Some(effect_class @ (EffectClass::E2 | EffectClass::E3)) = header.effect_class {
            txn.put_claim(SeqClaim {
                request: header.request_id,
                generation: Generation(0),
                executor: caller.device,
                executor_key: caller.key,
                effect_class,
                claimable_at: now,
                closed_at: None,
            })
            .await?;
        }
        let mut sibling = None;
        if let Some(parent) = header.parent_request
            && let Some(bytes) = txn.get(StateTable::Registers, request_key(parent)).await?
        {
            let mut record: RequestRecord = decode(&bytes)?;
            sibling = record.first_child.replace(header.request_id);
            txn.put(StateTable::Registers, request_key(parent), encode(&record)?)
                .await?;
        }
        let record = RequestRecord {
            submitted_epoch: Some(self.state.epoch),
            local_parent: header.parent_request.filter(|_| proven_parent.is_none()),
            sibling,
            first_child: None,
            digest: header.ancestry_digest,
            hop_count: header.hop_count,
            effect_class: header.effect_class,
            requester: caller.device,
            principal: caller.principal,
            appointment: None,
        };
        txn.put(
            StateTable::Registers,
            request_key(header.request_id),
            encode(&record)?,
        )
        .await?;
        if let Some(timeline) =
            rtk_retention::request::RequestTimeline::submitted(header.claimed_state_change)
        {
            txn.put(
                StateTable::Registers,
                crate::closure::request_key(header.request_id),
                encode(&timeline)?,
            )
            .await?;
        }
        Ok(())
    }

    /// Follow a request towards its closure (§6.5), for the messages that burn with it (§8.4).
    /// Whether one of those may be due now.
    async fn track_request(
        &self,
        txn: &mut P::Txn,
        caller: &Caller,
        header: &rtk_proto::PublicHeader,
        digest: HeaderDigest,
        now: Timestamp,
        closed: bool,
    ) -> BrokerResult<bool> {
        let request = header.subject_request();
        let (timeline_key, dependents_key) = (
            crate::closure::request_key(request),
            crate::closure::dependents_key(request),
        );
        let dependent = crate::closure::burns_with_request(header);
        if dependent {
            txn.put(StateTable::Registers, dependents_key, encode(&())?)
                .await?;
        }
        let mut record = match txn.get(StateTable::Registers, request_key(request)).await? {
            Some(bytes) => decode::<RequestRecord>(&bytes)?,
            None => return Ok(false),
        };
        let own = record.principal == caller.principal;
        let mut children = false;
        if own
            && header.claim_generation == Generation(0)
            && matches!(
                header.claimed_state_change,
                Some(StateChange::Cancel | StateChange::CancelDescendants)
            )
        {
            let mut pending = Vec::from_iter(record.first_child);
            let mut visited = 1; // Include the root.
            while let Some(id) = pending.pop() {
                visited += 1;
                if visited > rtk_delivery::CancellationTree::MAX_REQUESTS {
                    return Err(BrokerError::refused(Outcome::Overloaded));
                }
                let child: RequestRecord = decode(
                    &txn.get(StateTable::Registers, request_key(id))
                        .await?
                        .ok_or_else(BrokerError::not_found)?,
                )?;
                pending.extend(child.sibling);
                pending.extend(child.first_child);
                let mut claim: ClaimRecord = txn
                    .get(StateTable::Registers, claim_key(id))
                    .await?
                    .map(|b| decode(&b))
                    .transpose()?
                    .unwrap_or_default();
                if claim.closed_at.is_some() {
                    continue;
                }
                // A sealed handoff may have pruned this path. Fence every
                // known child, but never erase from a broker-only link.
                if record.submitted_epoch != Some(self.state.epoch) {
                    claim
                        .cancellation
                        .get_or_insert(CancellationEvidence::FenceOnly);
                    txn.put(StateTable::Registers, claim_key(id), encode(&claim)?)
                        .await?;
                    continue;
                }
                if claim.claim.is_some_and(|holder| holder.valid_at(now)) {
                    claim.cancellation = Some(CancellationEvidence::Shared);
                    txn.put(StateTable::Registers, claim_key(id), encode(&claim)?)
                        .await?;
                    continue;
                }
                claim.cancellation = None;
                claim.closed_at = Some(now);
                txn.put(StateTable::Registers, claim_key(id), encode(&claim)?)
                    .await?;
                let key = crate::closure::request_key(id);
                let mut timeline: rtk_retention::request::RequestTimeline = txn
                    .get(StateTable::Registers, key)
                    .await?
                    .map(|b| decode(&b))
                    .transpose()?
                    .unwrap_or_default();
                timeline.linked(digest, now);
                txn.put(StateTable::Registers, key, encode(&timeline)?)
                    .await?;
                if let Some(mut generation) = txn.get_claim(id).await? {
                    generation.closed_at = Some(now);
                    txn.put_claim(generation).await?;
                }
                children = true;
            }
        }
        let change = if let Some(change) = header.claimed_state_change {
            let verified = rtk_retention::request::resolve(
                &mut record.appointment,
                self.space,
                request,
                change,
                caller.principal,
                own,
            )
            .map_err(|e| BrokerError::from_outcome(&e))?;
            if matches!(change, StateChange::Appoint(_)) && own {
                txn.put(
                    StateTable::Registers,
                    request_key(request),
                    encode(&record)?,
                )
                .await?;
            }
            match verified {
                Some(StateChange::Cancel | StateChange::CancelDescendants) => {
                    closed.then_some(StateChange::Cancel)
                }
                other => other,
            }
        } else {
            None
        };
        let change = change.filter(|change| match change {
            StateChange::Decline => closed,
            StateChange::Complete
            | StateChange::Cancel
            | StateChange::DeadLetter
            | StateChange::AppointedAccept(_)
            | StateChange::AppointedResolve(_)
            | StateChange::Dispute => true,
            StateChange::Accept | StateChange::ResolveDispute => own,
            _ => false,
        });
        let stored = txn.get(StateTable::Registers, timeline_key).await?;
        let Some(change) = change else {
            return Ok(children || (dependent && stored.is_some()));
        };
        let mut timeline: rtk_retention::request::RequestTimeline = stored
            .map(|bytes| decode(&bytes))
            .transpose()?
            .unwrap_or_default();
        if change == StateChange::Decline {
            timeline.exhausted(digest, now);
        } else {
            timeline.record(change, digest, now);
        }
        txn.put(StateTable::Registers, timeline_key, encode(&timeline)?)
            .await?;
        Ok(children
            || dependent
            || txn
                .get(StateTable::Registers, dependents_key)
                .await?
                .is_some())
    }

    fn authorize_claim(&self, principal: PrincipalId, now: Timestamp) -> BrokerResult<()> {
        let granted = self.rights_at(principal, now);
        let result = authorize(
            &self.shared.registry,
            principal,
            &granted,
            rights::CLAIM,
            self.space,
            None,
            now,
        );
        if let Some(sink) = self.shared.trace.get() {
            // A claim has one required right. Do not copy any scoped right names.
            let held = crate::policy::holds(&granted, rights::CLAIM);
            sink.record(rtk_env::TraceRecord::new(
                "runtime.authorize.claim",
                rtk_codec::to_vec(&(principal, self.space, held)).unwrap_or_default(),
                rtk_codec::to_vec(&result.as_ref().map_err(rtk_types::HasOutcome::outcome))
                    .unwrap_or_default(),
                now,
            ));
        }
        result
    }

    /// Apply a claimed state change under the fence (§14.2), mirroring the claim into the
    /// store's claim table, which the evidence journal fences attempts against (§10.4).
    async fn apply_claim(
        &mut self,
        txn: &mut P::Txn,
        caller: &Caller,
        header: &rtk_proto::PublicHeader,
        change: StateChange,
        now: Timestamp,
        enrollment: &EnrollmentChecks,
    ) -> BrokerResult<ClaimChange> {
        let request = header.subject_request();
        let Some(request_record) = txn
            .get(StateTable::Registers, request_key(request))
            .await?
            .map(|bytes| decode::<RequestRecord>(&bytes))
            .transpose()?
        else {
            return Err(BrokerError::not_found());
        };
        if request_record.effect_class == Some(EffectClass::E1) {
            txn.require_e1().await?;
        }
        let mut record: ClaimRecord =
            match txn.get(StateTable::Registers, claim_key(request)).await? {
                Some(bytes) => decode(&bytes)?,
                None => ClaimRecord::default(),
            };
        if (record.closed_at.is_some() && change.lease().is_some())
            || (record.cancellation.is_some() && change.is_claim())
        {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        // A requester sees neither subsequent leases nor the broker's private
        // revocation feed. Use the same signed lease as every reader.
        let requester_cancel = header.claim_generation == Generation(0)
            && matches!(change, StateChange::Cancel | StateChange::CancelDescendants);
        let transition = rtk_retention::request::at_fence(
            change,
            header.claim_generation,
            record.closed_at.is_some() || record.claim.is_some_and(|claim| claim.valid_at(now)),
            record.cancellation == Some(CancellationEvidence::Shared),
        );
        // A claim held by a device that was revoked or left the space is fenced (§4.7): the
        // next claimant takes the request at the next generation without waiting for the lease.
        if !requester_cancel && let Some(claim) = record.claim {
            let holder = self.roster.members.get(&claim.holder);
            let lapsed = match holder.map(|e| (e.principal, e.certificate.statement.device)) {
                None => true,
                Some((principal, device)) => {
                    self.standing_at(txn, enrollment, principal, device).await?
                        == Standing::Inactive
                }
            };
            if lapsed {
                record.claim = None;
            }
        }
        let pool = txn
            .get(StateTable::Registers, pool_key(request))
            .await?
            .map(|bytes| decode::<(MessageRef, BTreeSet<DeviceId>)>(&bytes))
            .transpose()?;
        let slot = self.roster.slot(caller.principal, caller.device);
        let mut eligible = BTreeSet::new();
        if let Some((_, devices)) = &pool {
            if change.is_claim() && !devices.contains(&slot) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            eligible.clone_from(devices);
            if change == StateChange::Decline {
                // Retain past declines for the coordinator, but do not wait for a device
                // that can no longer take this work.
                for device in devices.difference(&record.declined) {
                    if *device == slot {
                        continue;
                    }
                    let active = match self.roster.members.get(device) {
                        Some(entry) => {
                            self.authorize_claim(entry.principal, now).is_ok()
                                && self
                                    .standing_at(
                                        txn,
                                        enrollment,
                                        entry.principal,
                                        entry.certificate.statement.device,
                                    )
                                    .await?
                                    != Standing::Inactive
                        }
                        None => false,
                    };
                    if !active {
                        eligible.remove(device);
                    }
                }
            }
        }
        let lease = change.lease().unwrap_or(DurationMs::ZERO);
        let trace = self.shared.trace.get().map(|sink| {
            (
                sink,
                rtk_delivery::trace::Input::Acquire {
                    request,
                    last: record.last_generation,
                    previous: record.claim,
                    eligible: eligible.clone(),
                    declined: record.declined.clone(),
                    holder: slot,
                    lease,
                },
            )
        });
        let mut coordinator = ClaimCoordinator::from_stored(
            request,
            record.last_generation,
            record.claim,
            eligible,
            record.declined.clone(),
        )?;
        coordinator.set_quorum(self.succession_quorum());
        if lease.as_millis() > self.shared.limits.claim_lease_ms {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let mut closed = false;
        match change {
            StateChange::Claim | StateChange::ClaimFor(_) => {
                if matches!(coordinator.state(), ClaimState::Held(current) if current.valid_at(now))
                {
                    // Exactly one claim generation is valid at a time: a contender loses.
                    return Err(BrokerError::refused(Outcome::Fenced));
                }
                self.authorize_claim(caller.principal, now)?;
                let result = coordinator.acquire(slot, now, lease);
                if let Some((sink, input)) = trace {
                    sink.record(rtk_env::TraceRecord::new(
                        input.machine(),
                        rtk_codec::to_vec(&input).unwrap_or_default(),
                        rtk_delivery::trace::encode(&result).unwrap_or_default(),
                        now,
                    ));
                }
                let claim = result?;
                if claim.claim_generation != header.claim_generation {
                    return Err(BrokerError::refused(Outcome::Fenced));
                }
                let target = crate::quorum::QuorumTarget::Request(request);
                self.arrive(txn, &target, caller.principal, now).await?;
                if let Some(parent) = request_record.local_parent {
                    let group = crate::quorum::QuorumTarget::Children(parent);
                    self.arrive(txn, &group, caller.principal, now).await?;
                    rtk_env::log::note!(
                        Info,
                        rtk_env::log::Step::Policy,
                        "accepted child lease counts toward claim quorums",
                        space = self.space
                    );
                }
            }
            StateChange::Renew | StateChange::RenewFor(_) => {
                coordinator.renew(slot, header.claim_generation, now, lease)?;
                // Taking the right away reaches work in flight too (§12.2): the lease runs out.
                self.authorize_claim(caller.principal, now)?;
            }
            StateChange::Decline => {
                coordinator.decline(slot, header.claim_generation, now)?;
                closed = transition == StateChange::Cancel;
            }
            StateChange::Complete => {
                coordinator.release(slot, header.claim_generation, now)?;
                closed = true;
            }
            StateChange::DeadLetter => {
                // Its holder may still redrive it (§10.1), so the claim stays as it is.
                return match coordinator.state() {
                    ClaimState::Held(claim)
                        if claim.accepts(slot, header.claim_generation, now) =>
                    {
                        Ok(ClaimChange::default())
                    }
                    _ => Err(BrokerError::refused(Outcome::Fenced)),
                };
            }
            StateChange::Cancel | StateChange::CancelDescendants => {
                if requester_cancel {
                    if request_record.principal != caller.principal {
                        return Err(BrokerError::refused(Outcome::Fenced));
                    }
                    if record.closed_at.is_some() {
                        return Ok(ClaimChange::default());
                    }
                } else if change != StateChange::Cancel
                    || !matches!(coordinator.state(), ClaimState::Held(claim)
                    if claim.accepts(slot, header.claim_generation, now))
                {
                    return Err(BrokerError::refused(Outcome::Fenced));
                }
                closed = transition == StateChange::Cancel;
                record.cancellation = (!closed).then_some(CancellationEvidence::Shared);
            }
            StateChange::FollowBurn { .. }
            | StateChange::Appoint(_)
            | StateChange::AppointedAccept(_)
            | StateChange::AppointedResolve(_)
            | StateChange::Accept
            | StateChange::Dispute
            | StateChange::ResolveDispute
            | StateChange::RoleChange
            | StateChange::Subscription(_)
            | StateChange::RevokeApproval
            | StateChange::Submit(_)
            | StateChange::RaiseRetentionFloor(_)
            | StateChange::AuthorityChange
            | StateChange::CloseSpace => {
                return Ok(ClaimChange::default());
            }
        }
        record.last_generation = coordinator.next_generation();
        record.claim = match coordinator.state() {
            ClaimState::Held(claim) => Some(claim),
            ClaimState::Unclaimed => None,
        };
        if change == StateChange::Decline {
            record.declined.insert(slot);
        }
        let mut report = None;
        if change == StateChange::Decline
            && !closed
            && coordinator.exhausted()
            && let Some((message, _)) = pool
        {
            closed = true;
            let denial = rtk_proto::Denial {
                sealed_rule: None,
                message,
                outcome: Outcome::NoWillingExecutor,
            };
            crate::reports::keep(txn, request_record.requester, &[denial.clone().into()]).await?;
            report = Some((request_record.requester, denial));
        }
        if closed {
            record.cancellation = None;
            record.closed_at = Some(now);
        }
        txn.put(StateTable::Registers, claim_key(request), encode(&record)?)
            .await?;
        let effect_class = request_record.effect_class.unwrap_or(EffectClass::E1);
        // Attempts name the number that the device signs with. Its key tells it from another
        // person's device of the same number, whose place in the roster differs (`slot`).
        let holder = record.claim.map_or(slot, |claim| claim.holder);
        let (executor, executor_key) = self
            .roster
            .members
            .get(&holder)
            .map_or((caller.device, caller.key), |entry| {
                (entry.certificate.statement.device, entry.key())
            });
        let previous = txn.get_claim(request).await?;
        // Cancellation closes the existing generation. A requester cancelling between
        // workers must not replace the executor and key recorded for that generation.
        let (executor, executor_key) = match &previous {
            Some(old) if requester_cancel && old.generation == record.last_generation => {
                (old.executor, old.executor_key)
            }
            _ => (executor, executor_key),
        };
        txn.put_claim(SeqClaim {
            request,
            generation: record.last_generation,
            executor,
            executor_key,
            effect_class,
            claimable_at: previous.map_or(now, |claim| claim.claimable_at),
            closed_at: record.closed_at,
        })
        .await?;
        Ok(ClaimChange {
            closed,
            exhaustion: report,
            closed_external: (closed && effect_class != EffectClass::E1).then_some(request),
        })
    }

    /// A strictly later witnessed position proves this request was already closed.
    /// Observe *after* closure, outside the shard writer. An intervening append can
    /// only move the boundary later. A crash before the marker leaves a possible gap.
    async fn observe_closure(&self, lease: SequencerLease, request: RequestId) -> BrokerResult<()> {
        let journals = &self.shared.journals;
        let head = journals.evidence.head(Scope::Space(self.space)).await?;
        let mut txn = journals.primary.sequenced(self.space, lease).await?;
        txn.put(
            StateTable::Registers,
            rtk_store::closed_after_id(request),
            head.position.to_be_bytes().to_vec(),
        )
        .await?;
        txn.commit().await?;
        Ok(())
    }

    /// A request addressed to principals that opted into a broker-enforced dispatch filter is
    /// refused here when the filter declines it (§12.9); the endpoint still decides the rest.
    async fn check_dispatch_consent(
        &self,
        txn: &mut P::Txn,
        caller: &Caller,
        header: &rtk_proto::PublicHeader,
        now: Timestamp,
    ) -> BrokerResult<()> {
        let Audience::Principals(targets) = &header.audience else {
            return Ok(());
        };
        if header.kind != Kind::Request {
            return Ok(());
        }
        for target in targets {
            if let Some(filter) = self.shared.consent_at(Some(txn), *target).await? {
                let world = self.consent_world(caller, header);
                if self
                    .shared
                    .consent_ceiling(filter, now, rtk_proto::ConsentAction::Dispatch, world)
                    .await?
                    .is_none()
                {
                    return Err(BrokerError::refused(Outcome::DeclinedByRecipientPolicy));
                }
            }
        }
        Ok(())
    }

    fn install_wakes(&mut self, seq: Seq, pending: PendingWakes) {
        // A sink attached after actor load needs the state *before* its first
        // committed grant, including any earlier unobserved wakes.
        if !self.wake_trace_started
            && let Some(first) = pending.records.first()
            && let Some(sink) = self.shared.trace.get()
        {
            let history = rtk_wake::WakeHistory::capture(
                &self.budgets,
                &self.coalescer,
                &self.cycles,
                first.at,
            );
            crate::wake_trace::Start::new(self.space, &self.shared.limits, history)
                .record(sink.as_ref(), first.at);
            self.wake_trace_started = true;
        }
        self.cached_wake_seq = Some(seq);
        self.budgets = pending.budgets;
        self.coalescer = pending.coalescer;
        self.cycles = pending.cycles;
        if let Some(sink) = self.shared.trace.get() {
            for record in pending.records {
                sink.record(record);
            }
        }
    }

    async fn resolve_wakes(&mut self, txn: &mut P::Txn) -> BrokerResult<()> {
        if let Some((key, expected, _)) = &self.unresolved {
            let stored = txn
                .get_dedup(*key)
                .await?
                .map(|bytes| decode::<Acceptance>(&bytes))
                .transpose()?;
            let committed = stored.as_ref() == Some(expected);
            if let Some((_, acceptance, pending)) = self.unresolved.take()
                && committed
            {
                self.install_wakes(acceptance.seq, pending);
                // Cursor delivery uses only committed records, and skips items
                // already delivered to a live session.
                let _ = self.fanout.send(Fanout::CatchUp).await;
            }
        }
        Ok(())
    }

    /// Compute each woken principal's grant (§11.2) from the sender's role rights, wake budgets,
    /// coalescing, the loop detector and any broker-enforced consent ceiling. The grant goes in
    /// each recipient's annotation; the sender's receipt names the reduction, never the rule.
    #[allow(clippy::too_many_arguments)]
    async fn grant_wakes(
        &self,
        caller: &Caller,
        header: &rtk_proto::PublicHeader,
        unfollowed: &BTreeSet<PrincipalId>,
        role_rights: &BTreeSet<rtk_policy::Right>,
        txn: &mut P::Txn,
        now: Timestamp,
        ceiling: WakeLevel,
    ) -> BrokerResult<(
        BTreeMap<PrincipalId, WakeLevel>,
        BTreeMap<PrincipalId, WakeLevel>,
        Option<Outcome>,
        Option<PendingWakes>,
    )> {
        let request = WakeRequest::new(header.wake_requested, header.wake_targets.iter().copied())?;
        if request.wake_requested() == WakeLevel::None {
            return Ok((BTreeMap::new(), BTreeMap::new(), None, None));
        }
        if caller.probationary && request.wake_targets().len() > 1 {
            // A probationary identity never multicasts (§13.3): waking several principals with
            // one message is refused for all of them, never silently trimmed.
            return Ok((
                BTreeMap::new(),
                BTreeMap::new(),
                Some(Outcome::WakeDenied {
                    reason: Some(rtk_types::WakeReason::NoRight),
                }),
                None,
            ));
        }
        // Attachment can race the awaits below. Observe all targets of this
        // send together or begin with the next send.
        let tracing = self.shared.trace.get().is_some();
        let mut pending = PendingWakes {
            budgets: self.budgets.clone(),
            coalescer: self.coalescer.clone(),
            cycles: self.cycles.clone(),
            records: Vec::new(),
        };
        let mut rights = wake_rights(role_rights, caller.probationary);
        if let Some(limits) = self.policy.wake_limits_at(caller.principal, now) {
            limits.apply(&mut rights);
        }
        let members = self.roster.principals();
        let mut grants = BTreeMap::new();
        let mut joins = BTreeMap::new();
        // The reduction the sender reads is that of the target granted least.
        let mut outcome: Option<(WakeLevel, Outcome)> = None;
        let mut reduce = |granted: WakeLevel, reduced: Outcome| {
            if outcome.as_ref().is_none_or(|(level, _)| granted < *level) {
                outcome = Some((granted, reduced));
            }
        };
        for target in request.wake_targets() {
            if !members.contains(target) {
                // Its endpoint refuses to name an outsider, so this one left meanwhile. The
                // roster tells any member as much.
                reduce(
                    WakeLevel::None,
                    Outcome::WakeDenied {
                        reason: Some(rtk_types::WakeReason::NotInSpace),
                    },
                );
                continue;
            }
            if unfollowed.contains(target) {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Delivery,
                    "wake target does not follow this thread",
                    space = header.space,
                    thread = header.thread
                );
                reduce(
                    WakeLevel::None,
                    Outcome::WakeDenied {
                        reason: Some(rtk_types::WakeReason::RecipientPolicy),
                    },
                );
                continue;
            }
            // Apply the extension at the source of the ceiling. A joined
            // wake must obey it just as a new grant does.
            let consent_ceiling = match self.shared.consent_at(Some(txn), *target).await? {
                Some(filter) => {
                    let world = self.consent_world(caller, header);
                    self.shared
                        .consent_ceiling(filter, now, rtk_proto::ConsentAction::Wake, world)
                        .await?
                        .unwrap_or(WakeLevel::None)
                }
                None => WakeLevel::Interrupt,
            }
            .min(ceiling);
            let quiet = self.shared.quiet_hours_ceiling(txn, *target, now).await?;
            for principal in pending.cycles.attempt(now, caller.principal, *target) {
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Policy,
                    "wake loop quarantine ended after quiet",
                    space = header.space,
                    principal
                );
            }
            let grant = grant_wake(WakeGrantInput {
                now,
                sender: caller.principal,
                recipient: *target,
                request: &request,
                rights: &rights,
                consent_ceiling,
                quiet_hours_ceiling: quiet,
                budgets: &mut pending.budgets,
                coalescer: &mut pending.coalescer,
                group: Some(self.space),
                role: None,
                message_seq: Some(self.state.next_seq),
                cycles: &pending.cycles,
            })?;
            if tracing {
                let input = crate::wake_trace::Grant {
                    space: self.space,
                    sender: caller.principal,
                    recipient: *target,
                    request: request.clone(),
                    rights: rights.clone(),
                    consent: consent_ceiling,
                    quiet,
                    seq: self.state.next_seq,
                };
                pending.records.push(rtk_env::TraceRecord::new(
                    "runtime.wake",
                    rtk_codec::to_vec(&input).unwrap_or_default(),
                    rtk_codec::to_vec(&grant).unwrap_or_default(),
                    now,
                ));
            }
            if let Some(level) = grant.coalesced_level {
                joins.insert(*target, level);
            }
            if grant.granted != WakeLevel::None {
                grants.insert(*target, grant.granted);
                if let Ok(CycleDecision::Quarantine(participants)) =
                    pending.cycles.record_edge(now, caller.principal, *target)
                {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Policy,
                        "wake loop, its participants wake nobody here until it is quiet",
                        space = header.space,
                        participants = participants.len()
                    );
                }
            }
            if let Some(reduced) = grant.outcome() {
                reduce(grant.coalesced_level.unwrap_or(grant.granted), reduced);
            }
        }
        Ok((
            grants,
            joins,
            outcome.map(|(_, outcome)| outcome),
            Some(pending),
        ))
    }

    /// Write one pointer per recipient queue (§15.1); a recipient at its queue limit gets none
    /// and catches up by cursor instead (§15.2).
    async fn queue_pointers(
        &self,
        txn: &mut P::Txn,
        record: &LogRecord,
        seq: Seq,
        sender: DeviceId,
    ) -> BrokerResult<Vec<DeviceId>> {
        // Membership commits and notices go to every current member, plus any
        // new devices in the commit. Neither needs per-recipient view classification.
        txn.put(StateTable::Registers, grant_head_key(), encode(&seq)?)
            .await?;
        let mut recipients: Vec<_> = self
            .roster
            .members
            .iter()
            .filter_map(|(&id, member)| (id != sender && member.joined_at <= seq).then_some(id))
            .collect();
        if let LogRecord::Commit(commit) = record {
            recipients.extend(commit.adds.iter().map(|cert| {
                self.roster
                    .slot(cert.statement.principal, cert.statement.device)
            }));
        }
        self.queue_devices(txn, seq, recipients).await
    }

    async fn queue_devices(
        &self,
        txn: &mut P::Txn,
        seq: Seq,
        recipients: Vec<DeviceId>,
    ) -> BrokerResult<Vec<DeviceId>> {
        if recipients.is_empty() {
            return Ok(recipients);
        }
        Ok(txn
            .queue_recipients(seq, recipients, self.shared.limits.recipient_queue_limit)
            .await?)
    }

    /// A content-free ping to each woken principal's devices that have no live session (§5).
    fn ping_offline(&self, record: &LogRecord, now: Timestamp) {
        let LogRecord::Message(message) = record else {
            return;
        };
        for (principal, level) in &message.grants {
            if *level == WakeLevel::None {
                continue;
            }
            let mut away = Vec::new();
            for id in self.roster.devices_of(*principal) {
                let device = (*principal, id);
                if !crate::push::ping(&self.shared, device, now)
                    && !self.shared.hub.is_online(device)
                {
                    away.push(device);
                }
            }
            // A partner's device registers at its home server, which alone can ping it.
            if !away.is_empty()
                && let Some(federation) = &self.shared.federation
                && let Some(org) = self.partner_org(*principal)
            {
                federation.wake(org, away);
            }
        }
    }

    /// The org whose server vouched for `principal` when a device of it was admitted here.
    fn partner_org(&self, principal: PrincipalId) -> Option<rtk_types::OrgId> {
        self.roster.members.values().find_map(|entry| {
            let Some(crate::wire::JournalAdmission::Admitted(receipt)) = &entry.journal_admission
            else {
                return None;
            };
            let permission = &receipt.statement.validation.statement.permission;
            (entry.principal == principal).then_some(permission.statement.org)
        })
    }

    /// Validate permission before the admission is completed, by what the principal's home answered if
    /// that is a peer.
    async fn validate_identity_permission(
        &self,
        org: rtk_types::OrgId,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        permission: Signed<crate::identity_admission::JournalPermission>,
        vouched: &mut Vouched,
    ) -> BrokerResult<Signed<crate::identity_admission::ValidatedAdmission>> {
        // The member can have answered an invitation from before this server changed its key.
        if !self.shared.keys.is_own_id(&permission.statement.sequencer) {
            return Err(BrokerError::not_found());
        }
        if let Some(federation) = &self.shared.federation
            && federation.home_of(org).is_some()
        {
            return vouched.take(&certificate, &permission, self.retry_after());
        }
        crate::identity_admission::validate(
            &self.shared,
            self.shared.broker_id(),
            certificate,
            permission,
        )
        .await
    }

    /// Keep the caller's request to be taken out of the space until a commit does it (§12.4). It has
    /// `read` the space so far.
    async fn leave(
        &mut self,
        caller: &Caller,
        read: Seq,
        refused: Option<Signed<crate::wire::RefusedWelcome>>,
    ) -> BrokerResult<Accepted> {
        self.member_write(caller).await?;
        let lease = self.writable().await?;
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let joined_at = self.member(caller)?.joined_at;
        if read < joined_at {
            return Err(BrokerError::refused(Outcome::EpochStale));
        }
        if let Some(signed) = refused {
            let value = signed.verify(&caller.key)?;
            let member = self.member(caller)?;
            if value.space != self.space
                || value.device != caller.device
                || value.joined_at != joined_at
                || read != joined_at
                || member
                    .consent
                    .as_ref()
                    .is_none_or(|c| c.statement.key_package_ref != value.package)
            {
                return Err(BrokerError::refused(Outcome::EpochStale));
            }
            drop(txn);
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Admission,
                "publishing the device's signed request to undo its admission",
                space = self.space,
                device = caller.device,
                seq = joined_at
            );
            return self
                .sequence_join_notice(Notice::WelcomeRefused(signed))
                .await;
        }
        let slot = self.roster.slot(caller.principal, caller.device);
        if !self.leaves(&mut txn, slot, joined_at).await? {
            let request = encode(&Leaving { joined_at })?;
            txn.put(StateTable::Registers, leaving_key(slot), request)
                .await?;
            txn.commit().await?;
        }
        Ok(Accepted {
            seq: None,
            data: None,
        })
    }

    /// Whether `device`, a member since `joined_at`, asked to be taken out of the space.
    async fn leaves(
        &self,
        txn: &mut P::Txn,
        device: DeviceId,
        joined_at: Seq,
    ) -> BrokerResult<bool> {
        let request = txn.get(StateTable::Registers, leaving_key(device)).await?;
        let request = request.map(|bytes| decode::<Leaving>(&bytes)).transpose()?;
        Ok(request.is_some_and(|leaving| leaving.joined_at == joined_at))
    }

    /// Other devices whose principals hold `invite`, the caller's own principal last (§4.6).
    fn readmitters(&self, caller: &Caller) -> BrokerResult<crate::wire::Readmitters> {
        self.member(caller)?;
        let others: BTreeSet<PrincipalId> = self
            .roster
            .members
            .iter()
            .filter(|(device, _)| **device != caller.device)
            .map(|(_, entry)| entry.principal)
            .collect();
        let mut principals: Vec<PrincipalId> = others
            .into_iter()
            .filter(|principal| {
                self.policy.locked() || holds(&self.rights_of(*principal), rights::INVITE)
            })
            .collect();
        principals.sort_by_key(|principal| *principal == caller.principal);
        Ok(crate::wire::Readmitters { principals })
    }

    async fn admission_validations(
        &self,
        commit: &MembershipCommit,
        vouched: Option<Vouched>,
    ) -> BrokerResult<Option<Vec<Signed<crate::identity_admission::ValidatedAdmission>>>> {
        if commit.permissions.is_empty() {
            return Ok(Some(Vec::new()));
        }
        if commit.permissions.len() != commit.adds.len()
            || commit.consents.len() != commit.adds.len()
        {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        crate::kt::refresh(&self.shared).await?;
        let first = vouched.is_none();
        let mut vouched = vouched.unwrap_or_default();
        let mut needs_home = false;
        let mut validations = Vec::new();
        for ((certificate, permission), consent) in commit
            .adds
            .iter()
            .zip(&commit.permissions)
            .zip(&commit.consents)
        {
            let value = permission.verify(&certificate.statement.device_key)?;
            if !self.shared.keys.is_own_id(&value.sequencer) {
                return Err(BrokerError::not_found());
            }
            if value.space != self.space
                || value.principal != certificate.statement.principal
                || value.device != certificate.statement.device
                || value.consent.as_ref() != Some(consent)
            {
                return Err(BrokerError::refused(Outcome::NotAdmitted));
            }
            let org = value.org;
            // A remote home authenticates its device before admission. A local home with
            // no KT entry may keep ordinary membership from endpoints' verified evidence,
            // but grants no journal read: the new leaf requires proof and must upgrade.
            let remote = Vouched::abroad(&self.shared, org);
            if first && remote {
                needs_home = true;
                continue;
            }
            // The appointed server has already checked the original home's
            // signed binding. It cannot issue a home journal receipt itself. A partner's
            // home is not the lost one and answers for its people as before.
            if !remote && self.shared.appointed.contains(&self.space) {
                continue;
            }
            if remote || self.shared.kt.entry(value.principal)?.is_some() {
                validations.push(
                    self.validate_identity_permission(
                        org,
                        certificate.clone(),
                        permission.clone(),
                        &mut vouched,
                    )
                    .await?,
                );
            }
        }
        Ok((!needs_home).then_some(validations))
    }

    async fn upgrade_identity_membership(
        &mut self,
        caller: Caller,
        permission: Signed<crate::identity_admission::JournalPermission>,
        mut vouched: Vouched,
    ) -> BrokerResult<crate::wire::IdentityMembershipAccepted> {
        self.member_write(&caller).await?;
        let lease = self.writable().await?;
        let mut tx = self.begin(lease).await?;
        let mut state = self.sync(&mut tx).await?;
        let entry = self.member(&caller)?;
        let joined_at = entry.joined_at;
        if permission.statement.space != self.space || permission.statement.consent.is_some() {
            return Err(BrokerError::not_found());
        }
        let validation = self
            .validate_identity_permission(
                caller.org,
                entry.certificate.clone(),
                permission,
                &mut vouched,
            )
            .await?;
        let now = self.now();
        if validation.statement.permission.statement.expires <= now {
            return Err(BrokerError::not_found());
        }
        let receipt = Signed::sign(
            crate::identity_admission::AdmissionReceipt {
                validation,
                generation: lease.generation,
                joined_at,
                accepted_at: now,
            },
            self.shared.keys.signing(),
        )?;
        let mut roster = (*self.roster).clone();
        let slot = roster.slot(caller.principal, caller.device);
        let entry = roster
            .members
            .get_mut(&slot)
            .ok_or_else(BrokerError::not_found)?;
        entry.journal_admission = Some(crate::wire::JournalAdmission::Admitted(Box::new(
            receipt.clone(),
        )));
        state.roster_version = state.roster_version.saturating_add(1);
        tx.put(StateTable::Registers, roster_key(), encode(&roster)?)
            .await?;
        tx.put(StateTable::Registers, space_state_key(), encode(&state)?)
            .await?;
        tx.commit().await?;
        self.install_roster(roster);
        self.state = state;
        Ok(crate::wire::IdentityMembershipAccepted { receipt })
    }

    /// A lost commit response can leave the actor behind its own durable log.
    /// Wait out an in-flight commit at the sequencer fence before waking readers.
    /// If the probe fails, keep the scan due and let cursor recovery retry.
    async fn recover_publication(&mut self, lease: SequencerLease) {
        self.retention_next = Some(Timestamp::UNIX_EPOCH);
        let refresh: BrokerResult<()> = async {
            let mut tx = self
                .shared
                .journals
                .primary
                .sequenced(self.space, lease)
                .await?;
            self.sync(&mut tx).await?;
            if let Some(bytes) = tx
                .get(
                    StateTable::Registers,
                    crate::retention_policy::deadline_key(),
                )
                .await?
            {
                self.retention_next = decode(&bytes)?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = refresh {
            retention::retry(&self.shared, self.space, &error);
        }
        let _ = self.fanout.send(Fanout::CatchUp).await;
    }

    /// Sequence an MLS commit with its roster delta (one commit per epoch, §7, APX-A-MLS-DS).
    async fn commit(
        &mut self,
        mut caller: Caller,
        commit: MembershipCommit,
        envelope: Envelope,
        vouched: Option<Vouched>,
    ) -> BrokerResult<CommitReply> {
        self.shared.journals.require_not_fail_closed()?;
        if !self.exists() {
            return Err(BrokerError::not_found());
        }
        let revoked = self.shared.caller_revoked(&caller).await?;
        let lease = self.writable().await?;
        let shared = self.shared.clone();
        let header = commit.header.statement.clone();
        let digest = commit.header.digest()?;
        // A restored member can replace only its own leaf. No change to the broker
        // roster or signing key. Members check the actual proposals in MLS (§4.6).
        if envelope.sender == Some(crate::mls::SenderType::NewMemberCommit) {
            if !self.policy.external_rejoin
                || !commit.adds.is_empty()
                || !commit.removes.is_empty()
                || !commit.welcome.is_empty()
                || commit.rotation.is_some()
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            self.member(&caller)?;
        }
        if header.op_class != OpClass::Membership || envelope.content_type != ContentType::Commit {
            return Err(BrokerError::refused(Outcome::HeaderMismatch));
        }
        let key = SendKey {
            sender_device: self.roster.slot(caller.principal, caller.device),
            space: self.space,
            request: header.request_id,
            idempotency_key: header.idempotency_key,
        };
        let dedup = send_dedup_key(&key)?;
        let AcceptanceFence {
            mut txn,
            state,
            prior,
            enrollment,
            now,
        } = self
            .begin_acceptance(
                lease,
                &mut caller,
                dedup,
                Accepting::Membership(&commit, revoked),
            )
            .await?;
        let now = state.time(now);
        if let Some(prior) = prior {
            drop(txn);
            if prior.header_digest != digest {
                self.member(&caller)?;
                return Err(BrokerError::refused(Outcome::HeaderMismatch));
            }
            return self
                .accepted(prior.seq, true)
                .await
                .map(Box::new)
                .map(CommitReply::Accepted);
        }
        if !commit.adds.is_empty() {
            self.require_open_at(&mut txn).await?;
        }
        crate::mls::check_epoch(envelope.epoch, state.epoch)?;
        // Something sequenced since, or the time, may have taken the right this commit rests on. What
        // changes authority is sealed, so any control counts whose sender could change it then. The
        // committer knows its own.
        if let Some(basis) = commit.rests_on {
            let changes = state.changes.as_ref();
            let change = changes.and_then(|changes| changes.beside(key.sender_device));
            if change.is_some_and(|seq| seq > basis.after)
                || basis.until.is_some_and(|until| now >= until)
            {
                return Err(BrokerError::refused(Outcome::EpochStale));
            }
        }
        if header.policy_generation != self.policy.generation {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        let role_rights = self.rights_at(caller.principal, now);
        let registry = &shared.registry;
        let mut added = BTreeSet::new();
        let mut readmission = false;
        let mut guests = BTreeMap::new();
        let mut change = crate::membership::Change::default();
        for cert in &commit.adds {
            let statement = &cert.statement;
            if self.roster.forgot(statement.device)
                && let Some(left) = txn
                    .get(
                        StateTable::Registers,
                        crate::wire::departure_key(statement.device),
                    )
                    .await?
                && let first = decode::<crate::wire::Departure>(&left)?.entry.principal
                && first != statement.principal
            {
                change.first_holders.insert(statement.device, first);
                // True whether or not this commit is accepted.
                Arc::make_mut(&mut self.roster)
                    .first_holders
                    .insert(statement.device, first);
            }
            // A commit that both removes and adds a device replaces its leaf (§4.6 step 4): only
            // on that device's own request, open for an hour, under the key the roster holds.
            let slot = self.roster.slot(statement.principal, statement.device);
            let replaces = commit.removes.contains(&slot);
            let asked = match self.roster.members.get(&slot) {
                Some(entry)
                    if replaces
                        && entry.principal == statement.principal
                        && entry.certificate.statement.device == statement.device
                        && entry.key() == statement.device_key =>
                {
                    txn.get(StateTable::Registers, readmission_key(slot))
                        .await?
                        .map(|bytes| decode::<Readmission>(&bytes))
                        .transpose()?
                        .is_some_and(|open| open.until > now)
                        && self
                            .standing_at(
                                &mut txn,
                                &enrollment,
                                statement.principal,
                                statement.device,
                            )
                            .await?
                            == Standing::Eligible
                }
                Some(_) => false,
                None => !replaces,
            };
            readmission |= replaces;
            if !asked
                || !added.insert(slot)
                || !self.policy.lock_permits(statement.principal)
                || (self.policy.lock.requires_principal_held()
                    && statement.key_custody != rtk_types::KeyCustody::PrincipalHeld)
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            // Its principal removed the device, and the journal says so. Members that know refuse the
            // Add and others accept it, which would split the space (§4.3, §7.7).
            if shared
                .journals
                .authority_at(
                    Some(&mut txn),
                    rtk_proto::Scope::Principal(statement.principal),
                    crate::journal::removed_device_key(statement.device),
                )
                .await?
                .is_some()
            {
                return Err(BrokerError::refused(Outcome::NotAdmitted));
            }
            // The broker checks what it can of the certificate (its signature, where the
            // admitting key is known to it); endpoints validate admission (§4.3).
            if let rtk_proto::Admitter::Device(admitter) = statement.admitted_by {
                let key = if admitter == statement.device {
                    Some(statement.device_key)
                } else {
                    self.roster
                        .member(statement.principal, admitter)
                        .map(RosterEntry::key)
                };
                if let Some(key) = key {
                    cert.verify(&key)?;
                }
            }
        }
        if !commit.adds.is_empty() {
            // A holder of `admit` alone admits whom it approved: a requester whose offer waits
            // for its Welcome (§12.2, §13.9). Anybody else takes `invite`.
            let agreed = shared.appointed.contains(&self.space)
                && crate::succession::switch::admit(&mut txn, caller.device, &commit).await?;
            if shared.appointed.contains(&self.space) {
                shared.journals.require_serving()?;
                if commit.permissions.len() != commit.adds.len()
                    || commit.consents.len() != commit.adds.len()
                {
                    return Err(BrokerError::refused(Outcome::NotAdmitted));
                }
                for (added, permission) in commit.adds.iter().zip(&commit.permissions) {
                    // The partner's home confirmed its own person a moment ago (`validations`).
                    if !agreed
                        && !Vouched::abroad(&shared, permission.statement.org)
                        && crate::succession::switch::listed(
                            &shared,
                            permission.statement.home.as_deref(),
                            now,
                        )
                        .is_none_or(|listed| {
                            listed.certificate != added.statement
                                || listed.org != permission.statement.org
                        })
                    {
                        rtk_env::log::note!(
                            Refused,
                            rtk_env::log::Step::Admission,
                            "the original home has not confirmed this admission key",
                            space = self.space,
                            principal = added.statement.principal
                        );
                        return Err(BrokerError::refused(Outcome::PolicyInputStale));
                    }
                    if shared
                        .journal_revoked(
                            Some(&mut txn),
                            added.statement.principal,
                            added.statement.device,
                        )
                        .await?
                    {
                        return Err(BrokerError::refused(Outcome::NotAdmitted));
                    }
                }
            }
            // The caller is a member and every added device passed the lock above.
            if !self.policy.locked()
                && (readmission
                    || !agreed
                        && !(holds(&role_rights, rights::ADMIT)
                            && self.approved(&mut txn, &caller, &commit.adds).await?))
            {
                authorize(
                    registry,
                    caller.principal,
                    &role_rights,
                    rights::INVITE,
                    self.space,
                    None,
                    now,
                )?;
            }
            // The Welcome slot holds a Welcome or nothing: anything else there is malformed
            // (there is no header claim for it to mismatch).
            crate::mls::check_welcome(&commit.welcome)
                .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
            guests = self.guests(&mut txn, &commit, now, &mut change).await?;
        } else if !commit.welcome.is_empty() {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        // A rotation commit installs the committer's new key in its own leaf, and nothing else:
        // its previous key signed the rotation, and the certificate naming the new key is the
        // committer's certificate with that key, admitted by the device itself and signed by
        // the new key (§4.5).
        if let Some(rotated) = &commit.rotation {
            let entry = self.member(&caller)?;
            let rotation = &rotated.rotation;
            let expected = rtk_proto::DeviceCertificate {
                device_key: rotation.new_key,
                admitted_by: rtk_proto::Admitter::Device(caller.device),
                ..entry.certificate.statement.clone()
            };
            if !commit.adds.is_empty()
                || !commit.removes.is_empty()
                || rotation.device != caller.device
                || rotation.old_key != entry.key()
                || rotated.certificate.statement != expected
            {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            rotation
                .verify(caller.principal)
                .map_err(|_| BrokerError::refused(Outcome::SignatureInvalid))?;
            rotated.certificate.verify(&rotation.new_key)?;
        }
        let mut removed = BTreeSet::new();
        for device in &commit.removes {
            let Some(entry) = self.roster.members.get(device) else {
                return Err(BrokerError::not_found());
            };
            // A link's creator removes the guests that came by it (§13.8).
            let own_guest = entry
                .guest
                .as_ref()
                .is_some_and(|guest| guest.creator == caller.principal)
                && self.guest(caller.principal).is_none();
            // Any member can carry out a departure or a journaled revocation alone.
            let leaves = commit.adds.is_empty()
                && commit.removes.len() == 1
                && (self.leaves(&mut txn, *device, entry.joined_at).await?
                    || (commit.rotation.is_none()
                        && shared
                            .journal_revoked(
                                Some(&mut txn),
                                entry.principal,
                                entry.certificate.statement.device,
                            )
                            .await?));
            // Replaced, and judged with its Add above.
            if entry.principal != caller.principal
                && !added.contains(device)
                && !own_guest
                && !leaves
            {
                authorize(
                    registry,
                    caller.principal,
                    &role_rights,
                    rights::REMOVE,
                    self.space,
                    None,
                    now,
                )?;
            }
            if !removed.insert(*device) {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
        }
        if !commit.consents.is_empty() {
            let references = crate::mls::welcome_references(&commit.welcome)
                .map_err(|_| BrokerError::refused(Outcome::Malformed))?;
            for (certificate, consent) in commit.adds.iter().zip(&commit.consents) {
                crate::identity_admission::check_join(
                    &certificate.statement,
                    consent,
                    self.space,
                    caller.principal,
                    &references,
                    now,
                )?;
            }
        }
        if commit
            .permissions
            .iter()
            .any(|permission| permission.statement.expires <= now)
        {
            // As its home answers for one that ran out.
            return Err(BrokerError::not_found());
        }
        // After what the commit itself shows, so that one that ran out does not wait for a home for ever.
        let Some(validations) = self.admission_validations(&commit, vouched).await? else {
            drop(txn);
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Broker,
                "membership requires current confirmation from a partner",
                space = self.space
            );
            return Ok(CommitReply::AskHomes(Box::new(commit), envelope));
        };
        let request = SendRequest {
            sender_device: self.roster.slot(caller.principal, caller.device),
            space: self.space,
            request: header.request_id,
            idempotency_key: header.idempotency_key,
            generation: lease.generation,
            holder: holder_device(lease),
            header_digest: digest,
        };
        let mut machine = self.machine(lease, state.next_seq)?;
        let decision = self.accept(&machine, now, &request)?;
        let acceptance = match decision {
            SequencerDecision::Accepted(acceptance) => {
                advance_sender(&mut txn, state.next_seq, &commit.header, key.sender_device).await?;
                // Last, so that a commit that is refused or repeated costs nobody a join.
                self.limit_joins(&mut txn, &caller, &commit, &validations, now)
                    .await?;
                acceptance
            }
            SequencerDecision::Deduplicated(prior) => {
                drop(txn);
                return self
                    .accepted(prior.seq, true)
                    .await
                    .map(Box::new)
                    .map(CommitReply::Accepted);
            }
            SequencerDecision::Overloaded { retry_after, .. } => {
                return Err(BrokerError::Overloaded { retry_after });
            }
        };
        let rotated = commit.rotation.map(|rotated| rotated.certificate);
        let rotates = rotated.is_some();
        let mut consents = commit.consents.into_iter();
        let mut next = state;
        next.retention_changed()?;
        let record = LogRecord::Commit(CommitRecord {
            sender_slot: (key.sender_device != caller.device).then_some(key.sender_device),
            header: commit.header,
            mls: commit.mls,
            accepted_at: next.stamp(now),
            epoch: envelope.epoch,
            adds: commit.adds,
            removes: commit.removes,
            welcome: commit.welcome,
        });
        let item = txn.append_ciphertext(dedup, record.encode()?).await?;
        if item.seq != acceptance.seq {
            return Err(BrokerError::Failed(
                "store sequence diverged from the sequencer",
            ));
        }
        let mut roster = (*self.roster).clone();
        if let LogRecord::Commit(c) = &record {
            for device in &c.removes {
                let before = match roster.departed.contains_key(device) {
                    true => None,
                    false => txn
                        .get(StateTable::Registers, crate::wire::departure_key(*device))
                        .await?
                        .map(|bytes| decode::<crate::wire::Departure>(&bytes))
                        .transpose()?,
                };
                let read = txn.get_cursor(*device).await?.unwrap_or(Seq(0));
                // A readmission ends a stay as well (§4.6): a device that was away reads up to it.
                if let Some((device, left)) = roster.remove(*device, acceptance.seq, before, read) {
                    let key = crate::wire::departure_key(device);
                    txn.put(StateTable::Registers, key, encode(&left)?).await?;
                    change.moved.push((device, left));
                }
            }
            // Each added device keeps its join-consent, given in the order of the adds.
            for cert in &c.adds {
                let slot = self
                    .roster
                    .slot(cert.statement.principal, cert.statement.device);
                if slot != cert.statement.device {
                    rtk_env::log::note!(
                        Info,
                        rtk_env::log::Step::Admission,
                        "assigned a separate member queue for a device number already in use",
                        space = self.space,
                        principal = cert.statement.principal
                    );
                }
                roster.members.insert(
                    slot,
                    RosterEntry {
                        principal: cert.statement.principal,
                        certificate: cert.clone(),
                        joined_at: acceptance.seq,
                        rotated_from: None,
                        consent: consents.next(),
                        journal_admission: Some(crate::wire::JournalAdmission::Pending),
                        guest: guests.get(&cert.statement.device).cloned(),
                    },
                );
            }
        }
        if let Some(certificate) = rotated
            && let Some(entry) = roster.members.get_mut(&key.sender_device)
        {
            entry.rotated_from = Some(entry.key());
            entry.certificate = certificate;
        }
        roster.epoch = envelope.epoch.saturating_add(1);
        next.next_seq = Seq(acceptance.seq.0 + 1);
        next.epoch = roster.epoch;
        next.roster_version = next.roster_version.saturating_add(1);
        for validation in validations {
            let cert = &validation.statement.certificate.statement;
            let device = roster.slot(cert.principal, cert.device);
            let receipt = Signed::sign(
                crate::identity_admission::AdmissionReceipt {
                    validation,
                    generation: lease.generation,
                    joined_at: acceptance.seq,
                    accepted_at: now,
                },
                shared.keys.signing(),
            )?;
            if let Some(entry) = roster.members.get_mut(&device) {
                entry.journal_admission =
                    Some(crate::wire::JournalAdmission::Admitted(Box::new(receipt)));
            }
        }
        let mut withdrawn = None;
        if let Some(public) = self
            .policy
            .card
            .as_ref()
            .and_then(|card| card.statement.admission_key.as_ref())
            && removed.difference(&added).any(|device| {
                self.roster.members.get(device).is_some_and(|member| {
                    let held = self.rights_of(member.principal);
                    holds(&held, rights::ADMIT) || holds(&held, rights::INVITE)
                })
            })
        {
            let key = encode(public)?;
            txn.put(StateTable::Registers, withdrawn_key(), key.clone())
                .await?;
            withdrawn = Some(key);
        }
        txn.put(StateTable::Registers, roster_key(), encode(&roster)?)
            .await?;
        for device in &removed {
            // Enrollment tickets cannot outlive the leaf that could answer them (§13.8).
            txn.put(
                StateTable::Registers,
                rtk_proto::enrollment_departure_key(*device),
                encode(&acceptance.seq)?,
            )
            .await?;
            for key in [readmission_key(*device), leaving_key(*device)] {
                txn.delete(StateTable::Registers, key).await?;
            }
        }
        txn.put(StateTable::Registers, space_state_key(), encode(&next)?)
            .await?;
        txn.put_dedup(dedup, encode(&acceptance)?).await?;
        let recipients = self
            .queue_pointers(&mut txn, &record, acceptance.seq, key.sender_device)
            .await?;
        machine.commit(request, &decision)?;
        if !removed.is_empty() {
            // A message may have waited only for the acknowledgment of a device that left (§8.4).
            txn.put(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
                encode(&Some(now))?,
            )
            .await?;
        }
        rtk_env::failpoint!("broker.before_membership_commit")
            .map_err(|_| BrokerError::refused(Outcome::Failed))?;
        let journaled = shared.journals.mode() == crate::journal::ServingMode::Serving;
        #[cfg(feature = "gateway-links")]
        if !journaled && !change.guest_uses.is_empty() {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        let committed = if journaled {
            // Staging found the place and the queue limits. Only the journal may commit it.
            drop(txn);
            let entry = |device: &DeviceId| Some((*device, roster.members.get(device)?.clone()));
            change.members = added.iter().filter_map(entry).collect();
            if rotates {
                change.members.extend(entry(&key.sender_device));
            }
            change.departed = removed
                .iter()
                .filter_map(|device| Some((*device, roster.departed.get(device)?.clone())))
                .collect();
            let journaled = crate::membership::Record {
                item,
                recipients,
                acknowledgement: encode(&acceptance)?,
                next,
                change,
                withdrawn,
            };
            self.journal_membership(lease, state, &journaled).await
        } else {
            txn.commit().await.map(drop).map_err(|error| {
                let unknown = matches!(error, rtk_store::StoreError::CommitUnknown);
                (unknown, error.into())
            })
        };
        if let Err((unknown, error)) = committed {
            if unknown {
                self.recover_publication(lease).await;
                for device in removed {
                    if !self.roster.members.contains_key(&device) {
                        let _ = self.fanout.send(Fanout::Remove(device)).await;
                    }
                }
            }
            return Err(error);
        }
        if !removed.is_empty() {
            self.retention_next = Some(now);
        }
        self.state = next;
        self.install_roster(roster);
        self.backlog.push_back(StoredAcceptance {
            key,
            accepted: acceptance,
            scheduled: true,
        });
        let reply = self.accepted_from(acceptance.seq, lease.generation, &record, false);
        self.publish(acceptance.seq, lease.generation, record).await;
        for device in removed {
            let _ = self.fanout.send(Fanout::Remove(device)).await;
        }
        reply.map(Box::new).map(CommitReply::Accepted)
    }

    /// Commit a membership commit that was decided at `state`, and say whether it may have happened
    /// all the same when it fails.
    async fn journal_membership(
        &self,
        lease: SequencerLease,
        state: SpaceState,
        accepted: &crate::membership::Record,
    ) -> Result<(), (bool, BrokerError)> {
        let event = rtk_proto::AuthorityEvent::Membership {
            space: self.space,
            record: encode(accepted).map_err(|error| (false, error))?,
        };
        #[cfg(feature = "gateway-links")]
        let uses = accepted.change.guest_uses.clone();
        #[cfg(feature = "gateway-links")]
        let shared = self.shared.clone();
        let earlier = self.unplaced().await.map_err(|error| (false, error))?;
        self.shared
            .journals
            .commit_authority_data(
                lease,
                &event,
                event.dedup_key().map_err(|error| (false, error.into()))?,
                crate::journal::AuthorityData {
                    earlier,
                    ..Default::default()
                },
                move |tx| {
                    Box::pin(async move {
                        use rtk_store::{ApplyTxn, StoreError};
                        let held = tx
                            .get_sequenced(StateTable::Registers, space_state_key())
                            .await?;
                        let held = held.as_deref().map(decode::<SpaceState>).transpose();
                        if held.map_err(crate::journal::store_invalid)? != Some(state) {
                            return Err(StoreError::Refused(Outcome::PolicyInputStale));
                        }
                        #[cfg(feature = "gateway-links")]
                        for guest in &uses {
                            guest
                                .validate(tx, state.time(shared.now()))
                                .await
                                .map_err(|e| {
                                    StoreError::Refused(rtk_types::HasOutcome::outcome(&e))
                                })?;
                        }
                        Ok(())
                    })
                },
            )
            .await
            .map(drop)
            .map_err(|error| (true, error))
    }

    async fn subscribe(
        &mut self,
        caller: Caller,
        after: Seq,
        subscriber: std::sync::Weak<Subscriber>,
    ) -> BrokerResult<Subscribed> {
        let recipient = self.reader(&caller, after).await?;
        // Stored recovery pages are available without a writer. Only the
        // current sequencer can promise notifications for later commits.
        if self.shared.journals.mode() != crate::journal::ServingMode::FailClosed {
            let lease = self.fence().await?;
            drop(self.begin(lease).await?);
        }
        let id = subscriber
            .upgrade()
            .ok_or_else(|| BrokerError::refused(Outcome::TargetUnavailable))?
            .session;
        self.fanout
            .send(Fanout::Subscribe(id, recipient, subscriber.clone()))
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        self.subscribers.retain(|_, s| s.strong_count() != 0);
        self.subscribers.insert(id, subscriber);
        rtk_env::failpoints::rendezvous("broker.before_subscribe_reply").await;
        Ok(Subscribed {
            recipient,
            burns: self.burns.clone(),
        })
    }

    /// Record endpoint receipts (§9.2) and advance the recipient's cursor on
    /// `delivered-to-endpoint`, then forward them to each message's sender.
    async fn receipts(
        &mut self,
        caller: Caller,
        receipts: Vec<Signed<Receipt>>,
    ) -> BrokerResult<()> {
        self.shared.journals.require_not_fail_closed()?;
        self.member(&caller)?;
        let now = self.now();
        let key = caller.key;
        if receipts.iter().any(|signed| {
            !rtk_retention::receipts::member_report(
                signed.statement.kind(),
                Some(caller.credential.statement.kind),
            )
        }) {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let checked = receipts.clone();
        let space = self.space;
        let device = caller.device;
        self.shared
            .journals
            .compute()
            .submit(move || {
                checked.iter().all(|signed| {
                    signed.verify(&key).is_ok()
                        && signed.statement.issuer() == Issuer::Device(device)
                        && matches!(signed.statement.subject(), ReceiptSubject::Message(r) if r.space == space)
                })
            })?
            .await?
            .then_some(())
            .ok_or(BrokerError::refused(Outcome::SignatureInvalid))?;
        let lease = self.fence().await?;
        let mut txn = self.begin(lease).await?;
        let mut state = self.sync(&mut txn).await?;
        let device = self.roster.slot(caller.principal, caller.device);
        if receipts.iter().any(|signed| matches!(signed.statement.subject(), ReceiptSubject::Message(reference) if reference.seq >= state.next_seq)) {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        // The signature and message binding have to survive primary loss.
        // Resolve the original sender before relinquishing the writer, then
        // apply each deletion claim only via the journal (also on retry).
        // In the embedded restore exception (§5.1) ordinary traffic is
        // available but authority writes are closed. Keep the entire
        // batch on the primary path there, including deletion receipts.
        let journal_deletions = self.shared.journals.mode() == crate::journal::ServingMode::Serving;
        let keys = self.shared.keys.clone();
        let queue_claim = |target| -> BrokerResult<_> {
            let signing = keys.signing();
            let claim = Receipt::new(
                ReceiptKind::Burned,
                ReceiptSubject::Message(target),
                Issuer::Broker(rtk_proto::BrokerId::from_key(&signing.verifying_key())),
                now,
            )?
            .for_queue(device)?;
            Ok(Signed::sign(claim, signing)?)
        };
        let mut pending = BTreeMap::new();
        for signed in &receipts {
            if journal_deletions
                && signed.statement.claims_deletion()
                && let ReceiptSubject::Message(target) = signed.statement.subject()
                && !pending.contains_key(target)
                && let Some(sender) =
                    crate::reports::sender(&mut txn, target, true, Some((device, &self.roster)))
                        .await?
            {
                // A global burn already cleared all pointers. A live ciphertext
                // here means sender() checked this device against its audience.
                let queue = if txn.ciphertext(target.seq).await?.is_some() {
                    Some(Box::new(queue_claim(*target)?))
                } else {
                    None
                };
                pending.insert(*target, (sender, signed, queue));
            }
        }
        let mut claims = Vec::new();
        if !pending.is_empty() {
            drop(txn);
            for (target, (sender, signed, queue)) in pending {
                let event = rtk_proto::AuthorityEvent::DeletionClaim {
                    space,
                    sender,
                    receipt: Box::new(signed.clone()),
                    queue: queue.clone(),
                };
                // A new observation time cannot make the same device delete
                // the same copy again. Keep and forward only the first claim.
                let key = rtk_proto::DedupKey(rtk_proto::tagged_digest(
                    "ratatoskr.broker.deletion-claim",
                    &(target, device),
                )?);
                let outcome = self
                    .shared
                    .journals
                    .commit_authority_keyed(lease, &event, key, |_| Box::pin(async { Ok(()) }))
                    .await?;
                if !matches!(outcome, rtk_store::AppendOutcome::Deduplicated(_)) {
                    claims.push((sender, signed.clone()));
                    if let Some(queue) = queue {
                        claims.push((sender, *queue));
                    }
                }
            }
            txn = self.begin(lease).await?;
            state = self.sync(&mut txn).await?;
        }
        let mut delivered_through: Option<Seq> = None;
        let mut acknowledged = false;
        let mut reported: BTreeMap<DeviceId, Vec<Report>> = BTreeMap::new();
        for signed in &receipts {
            if journal_deletions && signed.statement.claims_deletion() {
                continue;
            }
            if let ReceiptSubject::Message(reference) = signed.statement.subject()
                && let Some(sender) = crate::reports::sender(
                    &mut txn,
                    reference,
                    true,
                    (signed.statement.kind() == ReceiptKind::Burned)
                        .then_some((device, &self.roster)),
                )
                .await?
            {
                if matches!(
                    signed.statement.kind(),
                    ReceiptKind::DeliveredToEndpoint
                        | ReceiptKind::AcknowledgedByAgent
                        | ReceiptKind::AcknowledgedByEndpoint
                ) {
                    crate::delivery_outcome::observe(
                        &mut txn,
                        *reference,
                        caller.principal,
                        signed.statement.kind(),
                        now,
                    )
                    .await?;
                }
                if signed.statement.kind() == ReceiptKind::DeliveredToEndpoint && device != sender {
                    let seen =
                        rtk_proto::DedupKey(crate::audit::delivery_source(*reference, device)?);
                    if txn.get(StateTable::Registers, seen).await?.is_none() {
                        rtk_store::audit::Observation {
                            action: rtk_store::audit::Action::Delivered(*reference),
                            actor: device,
                            at: now,
                            generation: lease.generation,
                        }
                        .record(&mut txn)
                        .await?;
                        txn.put(StateTable::Registers, seen, vec![1]).await?;
                    }
                }
                let reports = reported.entry(sender).or_default();
                reports.push(signed.clone().into());
                // A delivery cursor may already have pruned this entry. Clear it
                // idempotently, including when the burn overtakes delivery.
                if signed.statement.claims_deletion()
                    && let Some(bytes) = txn.ciphertext(reference.seq).await?
                    && crate::acknowledgment::audience(
                        &LogRecord::decode(&bytes)?,
                        reference.seq,
                        &self.roster,
                    )
                    .contains(&device)
                {
                    txn.clear_pointer(device, reference.seq).await?;
                    reports.push(queue_claim(*reference)?.into());
                }
            }
            if signed.statement.kind().acknowledges()
                && let ReceiptSubject::Message(reference) = signed.statement.subject()
                && let Some(ciphertext) = txn.ciphertext(reference.seq).await?
            {
                let record = LogRecord::decode(&ciphertext)?;
                crate::read_claim::close(&mut txn, &caller, *reference, signed).await?;
                let recipients =
                    crate::acknowledgment::recipients(&record, reference.seq, &self.roster);
                if recipients.contains(&device) && record.digest()? == reference.header_digest {
                    let key = crate::acknowledgment::key(reference.seq);
                    let mut held: Acknowledgments = txn
                        .get(StateTable::Registers, key)
                        .await?
                        .map(|bytes| decode(&bytes))
                        .transpose()?
                        .unwrap_or_default();
                    held.entry(device).or_insert_with(|| signed.clone());
                    txn.put(StateTable::Registers, key, encode(&held)?).await?;
                    if recipients.iter().all(|device| held.contains_key(device)) {
                        acknowledged = true;
                    }
                }
            }
            if signed.statement.kind() == ReceiptKind::DeliveredToEndpoint
                && let ReceiptSubject::Message(reference) = signed.statement.subject()
            {
                delivered_through =
                    Some(delivered_through.map_or(reference.seq, |s| s.max(reference.seq)));
            }
            if matches!(
                signed.statement.kind(),
                ReceiptKind::AcknowledgedByAgent | ReceiptKind::ActedUpon
            ) && let ReceiptSubject::Message(reference) = signed.statement.subject()
            {
                // A burn removed what was counted, and nothing is counted after it.
                if !self.is_burned(&mut txn, reference.seq).await? {
                    let target = crate::quorum::QuorumTarget::Message(*reference);
                    self.arrive(&mut txn, &target, caller.principal, self.now())
                        .await?;
                }
            }
        }
        if let Some(seq) = delivered_through {
            txn.set_cursor(device, seq).await?;
            txn.prune_acknowledged(device).await?;
        }
        if acknowledged {
            // There may be no new log position and the deadline can be identical.
            state.retention_changed()?;
            txn.put(StateTable::Registers, space_state_key(), encode(&state)?)
                .await?;
            // The burn is due now (§8.4); stored with the receipts, so a crash cannot lose it.
            txn.put(
                StateTable::Registers,
                crate::retention_policy::deadline_key(),
                encode(&Some(now))?,
            )
            .await?;
        }
        for (sender, reports) in &reported {
            crate::reports::keep(&mut txn, *sender, reports).await?;
        }
        txn.commit().await?;
        if acknowledged {
            self.state = state;
            self.retention_next = Some(now);
        }
        for (sender, receipt) in claims {
            reported.entry(sender).or_default().push(receipt.into());
        }
        for (sender, reports) in reported {
            for report in reports {
                if let Report::Receipt(receipt) = report {
                    let receipts = vec![receipt];
                    let frame = Frame::wrap(0, &Receipts { receipts })?;
                    if let Some(owner) = self.roster.members.get(&sender) {
                        self.shared.hub.send(
                            (owner.principal, owner.certificate.statement.device),
                            &frame,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Record a recipient's typed denial for the message's sender (§6.4) and forward it. A device
    /// that was removed since still answers for what it read before.
    async fn denied(&mut self, caller: Caller, denial: rtk_proto::Denial) -> BrokerResult<()> {
        self.shared.journals.require_not_fail_closed()?;
        // Only the coordinator knows that every eligible worker declined.
        if denial.outcome == Outcome::NoWillingExecutor {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        self.reader(&caller, denial.message.seq).await?;
        let lease = self.fence().await?;
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let sender = crate::reports::sender(
            &mut txn,
            &denial.message,
            denial.outcome == Outcome::BurnedBeforeDelivery,
            None,
        )
        .await?
        .ok_or_else(BrokerError::not_found)?;
        crate::reports::keep(&mut txn, sender, &[denial.clone().into()]).await?;
        txn.commit().await?;
        if let Some(owner) = self.roster.members.get(&sender) {
            self.shared.hub.send(
                (owner.principal, owner.certificate.statement.device),
                &Frame::wrap(0, &denial)?,
            );
        }
        Ok(())
    }

    /// The reports kept for the calling device, without those up to `taken`, which it has.
    async fn reports(
        &mut self,
        caller: Caller,
        taken: u64,
    ) -> BrokerResult<crate::wire::KeptReports> {
        self.shared.journals.require_not_fail_closed()?;
        self.member(&caller)?;
        let lease = self.fence().await?;
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let (reports, through, lost_through) = crate::reports::read(
            &mut txn,
            self.roster.slot(caller.principal, caller.device),
            taken,
        )
        .await?;
        txn.commit().await?;
        Ok(crate::wire::KeptReports {
            lost_through,
            space: self.space,
            reports,
            through,
        })
    }

    /// Whether the message at `seq` burned.
    async fn is_burned(&self, txn: &mut P::Txn, seq: Seq) -> BrokerResult<bool> {
        Ok(txn
            .get(StateTable::Registers, crate::delivery_outcome::key(seq))
            .await?
            .map(|bytes| decode::<crate::delivery_outcome::DeliveryHistory>(&bytes))
            .transpose()?
            .is_some_and(|history| history.burned))
    }

    /// Count a member that acknowledged a message or claimed a request (§6.6).
    async fn arrive(
        &self,
        txn: &mut P::Txn,
        target: &crate::quorum::QuorumTarget,
        principal: PrincipalId,
        now: Timestamp,
    ) -> BrokerResult<()> {
        let key = crate::quorum::key(target);
        let mut presence: crate::quorum::Presence =
            match txn.get(StateTable::Registers, key).await? {
                Some(bytes) => decode(&bytes)?,
                None => Default::default(),
            };
        if presence.arrive(principal, now) {
            txn.put(StateTable::Registers, key, encode(&presence)?)
                .await?;
        }
        Ok(())
    }

    /// Set a quorum condition, or say how it stands (§6.6). A decision, once made, is kept.
    async fn watch_quorum(
        &mut self,
        caller: Caller,
        asked: crate::quorum::QuorumWatch,
    ) -> BrokerResult<crate::quorum::QuorumState> {
        use crate::quorum::{MAX_PARTICIPANTS, QuorumTarget};
        self.member_write(&caller).await?;
        let lease = self.writable().await?;
        let key = crate::quorum::key(&asked.target);
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let now = self.now();
        self.member(&caller)?;
        let mut presence: crate::quorum::Presence =
            match txn.get(StateTable::Registers, key).await? {
                Some(bytes) => decode(&bytes)?,
                None => Default::default(),
            };
        // Bind the saved result to the owner and every field of the original question.
        // Store only positions in its ordered participant set. A burn removes the presence
        // row, so the saved positions can no longer answer a question about that message.
        let decision_key = |owner: PrincipalId, watch: &crate::quorum::QuorumWatch| {
            encode(&(owner, watch)).map(|bytes| state_key("quorum-decision", &bytes))
        };
        if now >= asked.deadline
            && !presence.watches.is_empty()
            && let Some(bytes) = txn
                .get(
                    StateTable::Registers,
                    decision_key(caller.principal, &asked)?,
                )
                .await?
        {
            let (decision, counted): (_, Vec<bool>) = decode(&bytes)?;
            return Ok(crate::quorum::QuorumState {
                space: self.space,
                id: asked.id,
                decision,
                arrived: asked
                    .participants
                    .iter()
                    .zip(counted)
                    .filter_map(|(p, yes)| yes.then_some(*p))
                    .collect(),
            });
        }
        if let Some(watch) = presence.watches.get(&asked.id) {
            if watch.owner != caller.principal || watch.asked != asked {
                return Err(BrokerError::refused(Outcome::CasConflict));
            }
        } else {
            if asked.participants.len() > MAX_PARTICIPANTS
                || !asked.participants.is_subset(&self.roster.principals())
            {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            for (watch, decision) in presence.retire(now) {
                let counted: Vec<_> = watch
                    .asked
                    .participants
                    .iter()
                    .map(|p| watch.condition.arrived().contains(p))
                    .collect();
                txn.put(
                    StateTable::Registers,
                    decision_key(watch.owner, &watch.asked)?,
                    encode(&(decision, counted))?,
                )
                .await?;
            }
            if !presence.has_room(caller.principal) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let known = match &asked.target {
                QuorumTarget::Request(request) | QuorumTarget::Children(request) => txn
                    .get(StateTable::Registers, request_key(*request))
                    .await?
                    .is_some(),
                QuorumTarget::Message(message) => {
                    let sender = txn
                        .ciphertext(message.seq)
                        .await?
                        .and_then(|bytes| LogRecord::decode(&bytes).ok())
                        .and_then(|record| record.sender());
                    message.space == self.space
                        && !self.is_burned(&mut txn, message.seq).await?
                        && sender
                            .and_then(|device| self.roster.members.get(&device))
                            .is_some_and(|entry| entry.principal == caller.principal)
                }
            };
            if !known {
                return Err(BrokerError::not_found());
            }
            presence.watch(caller.principal, asked.clone(), now)?;
            // A new question already past its deadline has no history to preserve.
            // Do not let backdated registrations generate unlimited retired records.
            if now >= asked.deadline {
                return Ok(crate::quorum::QuorumState {
                    space: self.space,
                    id: asked.id,
                    decision: crate::quorum::QuorumDecision::ExpiredUnmet,
                    arrived: BTreeSet::new(),
                });
            }
        }
        let watch = presence
            .watches
            .get_mut(&asked.id)
            .ok_or_else(BrokerError::not_found)?;
        let decision = watch.condition.evaluate(now);
        let state = crate::quorum::QuorumState {
            space: self.space,
            id: asked.id,
            decision,
            arrived: watch.condition.arrived().clone(),
        };
        txn.put(StateTable::Registers, key, encode(&presence)?)
            .await?;
        txn.commit().await?;
        Ok(state)
    }

    async fn force_close(
        &mut self,
        caller: Caller,
        mut change: crate::request_control::ForceClose,
    ) -> BrokerResult<crate::request_control::ForceClosed> {
        self.member_write(&caller).await?;
        let lease = self.writable().await?;
        if change.record.unknown_attempts.len() > 4096
            || change.record.outstanding_cleanup.len() > 1024
        {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        self.member(&caller)?;
        if !crate::policy::holds(&self.rights_of(caller.principal), rights::ADMIN) {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let key = crate::request_control::key(change.record.request);
        if let Some(bytes) = txn.get(StateTable::Registers, key).await? {
            let mut previous: crate::request_control::ForceClosed = decode(&bytes)?;
            change.record.at = previous.record.at;
            if change.record != previous.record {
                return Err(BrokerError::refused(Outcome::CasConflict));
            }
            previous.acknowledgement.deduplicated = true;
            return Ok(previous);
        }
        if txn
            .get(StateTable::Registers, request_key(change.record.request))
            .await?
            .is_none()
        {
            return Err(BrokerError::not_found());
        }
        drop(txn);
        change.record.at = self.now();
        let report = change.record.clone();
        let operator = caller.principal;
        let device = caller.device;
        let caller_key = caller.key;
        let request = report.request;
        let event = rtk_proto::AuthorityEvent::RequestForceClose {
            space: self.space,
            request,
            operator,
            device,
            report: encode(&report)?,
        };
        let validate = self.session_validation();
        let slot = self.notice_slot(report.at);
        let earlier = self.unplaced().await?;
        let outcome = self
            .shared
            .journals
            .commit_authority_data(
                lease,
                &event,
                key,
                crate::journal::AuthorityData {
                    notice: slot,
                    earlier,
                    ..Default::default()
                },
                move |tx| {
                    Box::pin(async move {
                        validate()?;
                        let policy: SpacePolicy = rtk_store::ApplyTxn::get(tx, policy_key())
                            .await?
                            .map(|bytes| rtk_codec::from_slice(&bytes))
                            .transpose()
                            .map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?
                            .ok_or(rtk_store::StoreError::Refused(Outcome::PolicyInputStale))?;
                        let roster: Roster = rtk_store::ApplyTxn::get_sequenced(
                            tx,
                            StateTable::Registers,
                            roster_key(),
                        )
                        .await?
                        .map(|bytes| rtk_codec::from_slice(&bytes))
                        .transpose()
                        .map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?
                        .unwrap_or_default();
                        if !roster
                            .member(operator, device)
                            .is_some_and(|entry| entry.key() == caller_key)
                            || !crate::policy::holds(&policy.rights_of(operator), rights::ADMIN)
                        {
                            return Err(rtk_store::StoreError::Refused(Outcome::PolicyDenied));
                        }
                        if rtk_store::ApplyTxn::get_sequenced(
                            tx,
                            StateTable::Registers,
                            request_key(request),
                        )
                        .await?
                        .is_none()
                        {
                            return Err(rtk_store::StoreError::Refused(Outcome::NotFound));
                        }
                        Ok(())
                    })
                },
            )
            .await?;
        let record = match &outcome {
            rtk_store::AppendOutcome::Committed(_) => {
                self.unpublished += u64::from(slot.is_some());
                report
            }
            rtk_store::AppendOutcome::Deduplicated(entry) => {
                let (rtk_proto::AuthorityEvent::RequestForceClose { report, .. }, _) =
                    crate::journal::authority_record(entry.body())?
                else {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                };
                let previous: rtk_delivery::ForceCloseRecord = decode(&report)?;
                change.record.at = previous.at;
                if change.record != previous {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                previous
            }
        };
        self.publish_committed().await;
        self.retention_next = Some(Timestamp::UNIX_EPOCH);
        self.maintain_retention().await;
        Ok(crate::request_control::ForceClosed {
            space: self.space,
            record,
            acknowledgement: ack(&outcome),
        })
    }

    async fn change_floor(
        &mut self,
        caller: Caller,
        change: crate::floor::FloorChange,
    ) -> BrokerResult<crate::floor::FloorStatus> {
        use crate::floor::FloorAction;
        self.member_write(&caller).await?;
        let now = self.now();
        let mut policy = self.policy.clone();
        // Expiry follows the journaled deadline even across a restart. Observing it
        // alone must not advance the policy generation.
        let mut current = self.floor.clone();
        if let Some(floor) = &mut current {
            let before = floor.state();
            floor.tick(now);
            if floor.state() != before {
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Policy,
                    "the speaker's floor grant reached its deadline",
                    space = self.space
                );
            }
        }
        let mut floor_state = current.clone();
        let admin = crate::policy::holds(&self.rights_of(caller.principal), rights::ADMIN);
        match change.action.clone() {
            FloorAction::Enable if admin => {
                if floor_state.is_none() {
                    floor_state = Some(rtk_delivery::FloorControl::new());
                }
            }
            FloorAction::Disable if admin => floor_state = None,
            FloorAction::Request => {
                if !crate::policy::holds(&self.rights_of(caller.principal), rights::SEND) {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                let floor = floor_state
                    .as_mut()
                    .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?;
                floor.request(caller.principal);
            }
            FloorAction::Grant { holder, deadline } if admin => {
                if !self.roster.principals().contains(&holder) {
                    return Err(BrokerError::refused(Outcome::NotAdmitted));
                }
                floor_state
                    .as_mut()
                    .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?
                    .grant(holder, deadline, now, Ok(()))?;
            }
            FloorAction::Yield => {
                floor_state
                    .as_mut()
                    .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?
                    .yield_floor(caller.principal, now)?;
            }
            _ => return Err(BrokerError::refused(Outcome::PolicyDenied)),
        }
        if floor_state == current {
            return Ok(crate::floor::FloorStatus {
                floor: current,
                generation: self.policy.generation,
            });
        }
        policy.generation = policy
            .generation
            .next()
            .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?;
        let result = crate::floor::FloorStatus {
            floor: floor_state.clone(),
            generation: policy.generation,
        };
        self.change_policy_authorized(
            caller,
            crate::wire::PolicyChange {
                space: self.space,
                policy,
            },
            Some((change.action, floor_state)),
            None,
        )
        .await?;
        Ok(result)
    }

    /// Only a policy publisher can replace the private grant. A cursor
    /// beyond the current log would let it skip a future stop.
    fn check_anchor(&self, policy: &SpacePolicy, caller: &Caller, head: Seq) -> BrokerResult<()> {
        if let Some(anchor) = &policy.custody {
            let signed = anchor.verify(&caller.key)?;
            if signed.issuer != caller.device || signed.space != self.space || signed.through > head
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        Ok(())
    }

    /// Commit a new policy generation journal-first (§19 category 6) and sequence its notice.
    async fn change_policy(
        &mut self,
        caller: Caller,
        change: PolicyChange,
        retention: Option<(rtk_types::RetentionClass, Option<Seq>)>,
    ) -> BrokerResult<AuthorityAck> {
        self.change_policy_authorized(caller, change, None, retention)
            .await
    }
    async fn change_policy_authorized(
        &mut self,
        caller: Caller,
        change: PolicyChange,
        floor_update: Option<(
            rtk_delivery::FloorAction,
            Option<rtk_delivery::FloorControl>,
        )>,
        retention: Option<(rtk_types::RetentionClass, Option<Seq>)>,
    ) -> BrokerResult<AuthorityAck> {
        self.member_write(&caller).await?;
        let lease = self.notice_fence().await?;
        // Its other half is a sealed message, which a closed log can't take: members would go on
        // under the policy before.
        self.require_whole()?;
        self.member(&caller)?;
        self.require_open()?;
        let shared = self.shared.clone();
        let blob_guard = if retention.is_some() {
            Some(shared.blobs.deadlines(self.space).lock_owned().await)
        } else {
            None
        };
        let now = self.now();
        let current = self.policy.clone();
        let policy = change.policy;
        policy.validate(self.space)?;
        if policy.succession != current.succession
            && matches!(
                current.lock,
                rtk_identity::MembershipLock::BridgedPair { .. }
                    | rtk_identity::MembershipLock::UnlinkedBridgedPair { .. }
            )
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if policy.succession != current.succession
            && policy
                .succession
                .as_ref()
                .is_some_and(|p| !shared.keys.is_own(&p.origin))
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        policy.check_change(
            &current,
            caller.principal,
            floor_update.as_ref().map(|(action, _)| action),
            now,
        )?;
        if policy.custody != current.custody {
            self.check_anchor(
                &policy,
                &caller,
                Seq(self.state.next_seq.0.saturating_sub(1)),
            )?;
        }
        if policy.succession.is_some() && shared.appointed.is_empty() {
            shared
                .keys
                .retain_member_projection(&shared.state_directory)?;
        }
        // Retention comes with every published policy; only an administrator's sets it.
        let retention =
            retention.filter(|_| holds(&current.rights_at(caller.principal, now), rights::ADMIN));
        if policy.tightenings != current.tightenings
            && retention.is_none_or(|(_, through)| {
                through.is_none_or(|seq| {
                    seq >= self.state.next_seq
                        || policy.tightenings.iter().any(|rule| rule.through > seq)
                })
            })
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if policy
            .spend_through
            .is_some_and(|seq| seq >= self.state.next_seq)
            || policy.spend_through < current.spend_through
        {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        let pending = self.state.pending_floor;
        if let (Some((class, through)), Some((position, floor))) = (retention, pending)
            && class.floor() < floor
            && through.is_none_or(|seen| seen < position || seen >= self.state.next_seq)
        {
            return Err(BrokerError::refused(Outcome::PolicyInputStale));
        }
        let retention = retention.map(|(class, _)| class);
        if policy.card.is_some()
            && (current.visibility != policy.visibility || policy.card != current.card)
        {
            if caller.probationary {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            // What a published card says follows the space's policy and its label. Only a card
            // that is new, or shown to others than before, counts as created (§13.3).
            let created = current.card.is_none() || current.visibility != policy.visibility;
            if created {
                shared.charge_card(&caller, now)?;
            }
            if let Some(card) = &policy.card {
                card.verify(&caller.key)?;
            }
        }
        let event = rtk_proto::AuthorityEvent::PolicyGeneration {
            space: self.space,
            generation: policy.generation,
            policy: match &floor_update {
                Some((_, floor)) => encode(&crate::floor::PolicyRecord::FloorV1 {
                    policy: policy.clone(),
                    floor: floor.clone(),
                })?,
                None => encode(&policy)?,
            },
        };
        let expected = current.generation;
        let budget_slices = policy.budgets.clone();
        let validate = self.session_validation();
        let slot = self.notice_slot(now);
        let earlier = self.unplaced().await?;
        let outcome = shared
            .journals
            .commit_authority_data(
                lease,
                &event,
                event.dedup_key()?,
                crate::journal::AuthorityData {
                    sequenced_at: retention.map(|_| self.state.time(now)),
                    retention,
                    notice: slot,
                    earlier,
                    ..Default::default()
                },
                move |tx| {
                    Box::pin(async move {
                        validate()?;
                        let stored = rtk_store::ApplyTxn::get(tx, policy_key()).await?;
                        let generation = stored
                            .map(|bytes| rtk_codec::from_slice::<SpacePolicy>(&bytes))
                            .transpose()
                            .map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?
                            .map(|p| p.generation);
                        if generation != Some(expected) {
                            return Err(rtk_store::StoreError::Refused(Outcome::PolicyInputStale));
                        }
                        let state =
                            crate::journal::notice_state(tx, slot.map(|slot| slot.seq)).await?;
                        if retention.is_some() && state.pending_floor != pending {
                            return Err(rtk_store::StoreError::Refused(Outcome::PolicyInputStale));
                        }
                        crate::budget::validate_slices(tx, &budget_slices).await
                    })
                },
            )
            .await?;
        drop(blob_guard);
        // Its notice precedes those of the burns that the scan below may commit.
        self.notices_pending = true;
        self.unpublished +=
            u64::from(slot.is_some() && matches!(&outcome, rtk_store::AppendOutcome::Committed(_)));
        self.policy = policy;
        // Committed whatever becomes of the steps below. A burn is refused while this differs from
        // what is stored.
        self.state.policy_generation = self.policy.generation;
        if let Some((_, floor)) = floor_update {
            self.floor = floor;
        }
        if let Some(retention) = retention {
            self.state.pending_floor = None;
            self.retention_policy = Some((self.policy.generation, retention));
            // apply_authority durably schedules the same event-aware scan.
            self.retention_next = Some(Timestamp::UNIX_EPOCH);
        }
        self.list();
        if retention.is_some() {
            // Scan inputs can change after the policy committed (§19).
            // The result of that maintenance cannot change the answer.
            self.maintain_retention().await;
        } else {
            self.publish_committed().await;
        }
        Ok(ack(&outcome))
    }

    async fn deliver_batch(
        &mut self,
        requests: &[(Recipient, Seq)],
    ) -> BrokerResult<Vec<crate::wire::ViewClass>> {
        self.shared.journals.require_not_fail_closed()?;
        // This branch bypasses `handle`: settle committed authority work before any release
        // decision and publish its notices, just as other state-dependent commands do.
        if self.shared.journals.needs_repair(Scope::Space(self.space)) {
            self.refresh().await?;
        }
        let targets = requests.iter().map(|(_, seq)| *seq).collect();
        let hidden = self.expire_content(Some(targets)).await?;
        let version = self.state.retention_version();
        let lease = self.fence().await?;
        let mut tx = self.begin(lease).await?;
        // Never record a handoff based on visibility before a competing change.
        self.sync(&mut tx).await?;
        self.require_scan_version(version)?;
        // Every viewer still gets a separate authorization. Only the signed
        // record and burn history are common within this fenced transaction.
        let mut viewers = BTreeMap::new();
        for (index, &(recipient, seq)) in requests.iter().enumerate() {
            viewers
                .entry(seq)
                .or_insert_with(Vec::new)
                .push((index, recipient));
        }
        let mut results = vec![crate::wire::ViewClass::Skip; requests.len()];
        let mut dirty = false;
        for (seq, recipients) in viewers {
            let Some(ciphertext) = tx.ciphertext(seq).await? else {
                continue;
            };
            let record = LogRecord::decode(&ciphertext)?;
            let key = crate::delivery_outcome::key(seq);
            let mut delivery = if matches!(record, LogRecord::Message(_)) {
                let target = rtk_types::MessageRef {
                    space: self.space,
                    seq,
                    header_digest: record.digest()?,
                };
                let history = tx
                    .get(StateTable::Registers, key)
                    .await?
                    .map(|bytes| decode::<crate::delivery_outcome::DeliveryHistory>(&bytes))
                    .transpose()?
                    .unwrap_or_else(|| crate::delivery_outcome::DeliveryHistory::new(target));
                if history.target != target || history.burned {
                    continue;
                }
                Some(history)
            } else {
                None
            };
            let mut changed = false;
            for (index, recipient) in recipients {
                let class = crate::wire::classify(&record, seq, recipient);
                if class == crate::wire::ViewClass::Skip {
                    continue;
                }
                if hidden.contains(&seq) {
                    results[index] = crate::wire::ViewClass::Header;
                    continue;
                }
                if class != crate::wire::ViewClass::Header
                    && let Some(history) = &mut delivery
                {
                    changed |= history.delivered.insert(recipient.slot);
                }
                results[index] = class;
            }
            // The fence serializes read/merge/write, even for duplicate holders.
            // Store one monotonic set per sequence instead of a row per viewer.
            if let Some(history) = delivery.filter(|_| changed) {
                tx.put(StateTable::Registers, key, encode(&history)?)
                    .await?;
                dirty = true;
            }
        }
        if dirty {
            tx.commit().await?;
        }
        Ok(results)
    }

    async fn read_file(
        &mut self,
        caller: &Caller,
        request: crate::sequencer_key::FileRead,
        visibility: &crate::session::Visibility,
    ) -> BrokerResult<crate::blob::BlobChunk> {
        self.shared.journals.require_serving()?;
        // A file takes no position. Where a restore closed the space, its messages stay
        // readable, and so do the files of those the primary still shows (§19).
        let lease = self.notice_fence().await?;
        let dir = self.shared.blobs.dir.clone();
        let broker = self.shared.broker_id();
        let device = caller.device;
        let get = request.get;
        let now = self.shared.now();
        let message = run_compute(&self.shared, move || {
            request
                .message(&dir, broker, lease.generation, device, now)
                .map_err(|_| BrokerError::not_found())
        })
        .await?;
        let reader = self
            .reader(caller, Seq(message.seq.0.saturating_sub(1)))
            .await?;
        if self
            .expire_content(Some([message.seq].into()))
            .await?
            .contains(&message.seq)
        {
            return Err(BrokerError::not_found());
        }
        let version = self.state.retention_version();
        let scope = Scope::Space(self.space);
        let applied = self
            .shared
            .journals
            .primary
            .applied_head(JournalKind::Authority, scope)
            .await?;
        let mut tx = self.begin(lease).await?;
        self.sync(&mut tx).await?;
        self.require_scan_version(version)?;
        let head = self.shared.journals.authority.head(scope).await?;
        if head.position != applied.position || head.hash != applied.hash {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        let bytes = tx
            .ciphertext(message.seq)
            .await?
            .ok_or_else(BrokerError::not_found)?;
        let record = LogRecord::decode(&bytes)?;
        if !matches!(
            crate::wire::classify(&record, message.seq, reader),
            crate::wire::ViewClass::Message(_) | crate::wire::ViewClass::Joined(_)
        ) || record.digest()? != message.header_digest
        {
            return Err(BrokerError::not_found());
        }
        let LogRecord::Message(sent) = record else {
            return Err(BrokerError::not_found());
        };
        if sent.header.statement.burn_class.is_per_principal()
            && !crate::read_claim::open_for(&mut tx, caller, message).await?
        {
            return Err(BrokerError::not_found());
        }
        let chunk = self
            .shared
            .blobs
            .read_use(&mut tx, &get, message, self.now(), visibility)
            .await?;
        tx.commit().await?;
        Ok(chunk)
    }

    async fn read_claim(
        &mut self,
        caller: &Caller,
        message: rtk_types::MessageRef,
        request: crate::read_claim::ReadClaimRequest,
    ) -> BrokerResult<crate::read_claim::ReadClaimGrant> {
        if self.shared.journals.needs_repair(Scope::Space(self.space)) {
            self.refresh().await?;
        }
        self.member_write(caller).await?;
        if self
            .expire_content(Some([message.seq].into()))
            .await?
            .contains(&message.seq)
        {
            return Err(BrokerError::refused(Outcome::NotVisible));
        }
        let lease = self.writable().await?;
        match self
            .delivery_state(message, self.roster.slot(caller.principal, caller.device))
            .await?
        {
            Some(rtk_retention::copy::CopyState::Delivered) => {}
            Some(_) => return Err(BrokerError::refused(Outcome::TargetBurned)),
            None => return Err(BrokerError::refused(Outcome::NotVisible)),
        }
        let version = self.state.retention_version();
        let mut tx = self.begin(lease).await?;
        self.sync(&mut tx).await?;
        self.require_scan_version(version)?;
        self.member(caller)?;
        crate::read_claim::record(&self.shared, lease, tx, caller, message, request, version).await
    }

    async fn delivery_state(
        &self,
        target: rtk_types::MessageRef,
        device: DeviceId,
    ) -> BrokerResult<Option<rtk_retention::copy::CopyState>> {
        let mut tx = self
            .shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, Scope::Space(self.space), None)
            .await?;
        let value = rtk_store::ApplyTxn::get_sequenced(
            &mut tx,
            StateTable::Registers,
            crate::delivery_outcome::key(target.seq),
        )
        .await?;
        let history = value
            .map(|bytes| decode::<crate::delivery_outcome::DeliveryHistory>(&bytes))
            .transpose()?;
        if let Some(history) = history.filter(|h| h.target == target)
            && (history.burned || history.delivered.contains(&device))
        {
            return Ok(Some(history.state(device)));
        }
        // A live message can still have a handoff from a pre-upgrade writer.
        let decision = rtk_store::ApplyTxn::get_sequenced(
            &mut tx,
            StateTable::Registers,
            crate::delivery_outcome::recipient_key(target.seq, device),
        )
        .await?
        .map(|bytes| decode::<rtk_types::MessageRef>(&bytes))
        .transpose()?;
        Ok((decision == Some(target)).then_some(rtk_retention::copy::CopyState::Delivered))
    }

    /// The one rule for who can burn a message on request (§8.4): the author their own, from any of
    /// their devices, and holders of `burn` the others'. A report is evidence, so of others only the
    /// moderators it was made to can let go of it (§9.4). A control is part of how members got to
    /// where they are, so its author needs `burn`, too.
    fn may_burn(
        &self,
        caller: &Caller,
        message: &MessageRecord,
        seq: Seq,
        now: Timestamp,
    ) -> BrokerResult<()> {
        let header = &message.header.statement;
        let author = message.author.or_else(|| {
            // Older records have only a device slot. A later occupant is
            // never evidence of who used the slot when the message arrived.
            let slot = message.sender_slot.unwrap_or(header.sender_device);
            self.roster
                .members
                .get(&slot)
                .filter(|entry| entry.joined_at <= seq)
                .or_else(|| {
                    self.roster
                        .departed
                        .get(&slot)
                        .filter(|left| left.entry.joined_at <= seq && seq < left.until)
                        .map(|left| &left.entry)
                })
                .filter(|entry| entry.certificate.statement.device == header.sender_device)
                .map(|entry| entry.principal)
        });
        if author == Some(caller.principal) && header.kind != Kind::Control {
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Policy,
                "authorized burn by the original author",
                space = self.space,
                seq = seq
            );
            return Ok(());
        }
        if let Some(moderators) = header.reports_to() {
            return if moderators.contains(&caller.principal) {
                Ok(())
            } else {
                Err(BrokerError::refused(Outcome::PolicyDenied))
            };
        }
        authorize(
            &self.shared.registry,
            caller.principal,
            &self.rights_at(caller.principal, now),
            rights::BURN,
            self.space,
            None,
            now,
        )
    }

    async fn burn(
        &mut self,
        caller: Caller,
        target: MessageRef,
        authorization: BurnAuthorization,
    ) -> BrokerResult<AuthorityAck> {
        self.member_write(&caller).await?;
        let lease = self.decidable().await?;
        self.undisputed(target.seq)?;
        let shared = self.shared.clone();
        let now = self.now();
        if let BurnAuthorization::Explicit(request) = &authorization {
            if crate::identity_admission::Vouched::abroad(&shared, caller.org) {
                // The authenticated home checked its own journal before forwarding.
                request.verify(&caller.key)?;
            } else {
                crate::identity::check_burn_key(&shared, &caller, request, now).await?;
            }
            let signed = &request.statement;
            if signed.requester != caller.device || signed.target != target {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        }
        if target.space != self.space {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let items = shared
            .journals
            .primary
            .read_space_from(self.space, target.seq, 1)
            .await?;
        let found = items
            .into_iter()
            .find(|item| item.seq == target.seq)
            .map(|item| LogRecord::decode(&item.ciphertext).map(|record| (item.generation, record)))
            .transpose()?;
        let sender = found.as_ref().and_then(|(_, record)| record.sender());
        let wake_denied = found
            .as_ref()
            .is_some_and(|(_, record)| record.wake_denied());
        let link = match &found {
            Some((_, LogRecord::Message(message))) => message.link,
            _ => None,
        };
        let (notice, burn_proof) = match found {
            Some((generation, record)) if record.digest()? == target.header_digest => {
                let message = match &record {
                    // What changes authority or stops work is no content either: a member that
                    // was away would miss it and hold another state than the rest.
                    LogRecord::Message(message)
                        if message.header.statement.op_class != OpClass::Control
                            && message.header.statement.kind != Kind::Interrupt =>
                    {
                        message
                    }
                    // A commit has no content, and nobody could follow the group past a hole
                    // where one was.
                    _ => {
                        return Err(BrokerError::refused(Outcome::PolicyDenied));
                    }
                };
                let header = message.header.clone();
                match &authorization {
                    BurnAuthorization::Explicit(_) => {
                        self.may_burn(&caller, message, target.seq, now)?
                    }
                    BurnAuthorization::Projection(end) => end
                        .authorizes(&header)
                        .map_err(|_| BrokerError::refused(Outcome::PolicyDenied))?,
                    _ => return Err(BrokerError::refused(Outcome::PolicyDenied)),
                }
                // The signed header carries the message's retention envelope (§6.3,
                // §8.3). Refuse before journaling any suppression or publishing a notice.
                let current = shared
                    .journals
                    .authority_state(Scope::Space(self.space), crate::retention_policy::key())
                    .await?
                    .map(|bytes| decode::<(Generation, rtk_types::RetentionClass)>(&bytes))
                    .transpose()?;
                let envelope = retention::retention_envelope(
                    &header.statement,
                    current,
                    self.state.pending_floor,
                );
                if now
                    < envelope
                        .floor_at(record.accepted_at())
                        .map_err(|error| BrokerError::from_outcome(&error))?
                {
                    return Err(BrokerError::refused(Outcome::BurnConflictsRetentionFloor));
                }
                if let BurnAuthorization::Explicit(request) = &authorization
                    && !rtk_retention::integrity::asked_in_time(
                        &request.statement,
                        record.accepted_at(),
                        now,
                    )
                {
                    return Err(BrokerError::refused(Outcome::PolicyInputStale));
                }
                let tombstone = Signed::sign(
                    rtk_proto::Tombstone {
                        seq: target.seq,
                        signed_header: header,
                        burn_authorization: authorization,
                        time: now,
                    },
                    shared.keys.signing(),
                )?;
                let annotation = shared.signer().annotation(
                    self.space,
                    target.seq,
                    generation,
                    &record,
                    WakeLevel::None,
                )?;
                (
                    tombstone.statement.notice()?,
                    Some(Box::new((tombstone, annotation))),
                )
            }
            Some(_) => return Err(BrokerError::not_found()),
            None => {
                // Already burned (or never existed). The first burn decided it (a serial
                // decision, §15.1): any later request, from anyone, gets that burn's result
                // and never appends a second one.
                let existing = shared
                    .journals
                    .authority_state(
                        Scope::Space(self.space),
                        crate::journal::burn_key(target.seq),
                    )
                    .await?
                    .ok_or_else(BrokerError::not_found)?;
                let first: BurnNotice = decode(&existing)?;
                if first.header_digest != target.header_digest {
                    return Err(BrokerError::not_found());
                }
                (first, None)
            }
        };
        let seq = notice.seq;
        let mut tx = self.begin(lease).await?;
        let (inputs, mut history) =
            crate::delivery_outcome::for_burn(&mut tx, target, self.state).await?;
        if let Some(proof) = &burn_proof {
            history.wake_denied = wake_denied;
            history.sign_burn(
                sender.ok_or_else(BrokerError::not_found)?,
                &proof.0.statement.signed_header.statement,
                now,
                shared.keys.signing(),
                None,
            )?;
        }
        drop(tx);
        let event = rtk_proto::AuthorityEvent::Burn(notice);
        let slot = self.burn_slot(now);
        let earlier = self.unplaced().await?;
        rtk_env::failpoint!("broker.before_explicit_burn")
            .map_err(|_| BrokerError::refused(Outcome::PolicyDenied))?;
        let outcome = shared
            .journals
            .commit_burn(
                lease,
                &event,
                crate::journal::AuthorityData {
                    delivery: Some(history),
                    burn_proof,
                    notice: slot,
                    sequenced_at: slot.is_none().then_some(now),
                    earlier,
                    ..Default::default()
                },
                link,
                move |tx| inputs.validate(tx),
            )
            .await?;
        if matches!(&outcome, rtk_store::AppendOutcome::Committed(_)) {
            self.state.stamp(now);
            self.unpublished += u64::from(slot.is_some());
        }
        // Decided: no queued frame of the item is sent from now on.
        self.burns.burn(seq);
        self.publish_committed().await;
        rtk_env::failpoint!("broker.after_explicit_burn")
            .map_err(|_| BrokerError::refused(Outcome::OutcomeUnknown { reason: None }))?;
        Ok(ack(&outcome))
    }

    /// The join link `principal` came by, while it is a guest (§13.5).
    fn guest(&self, principal: PrincipalId) -> Option<&crate::wire::Guest> {
        self.roster
            .members
            .values()
            .filter(|entry| entry.principal == principal)
            .find_map(|entry| entry.guest.as_ref())
    }

    /// What `principal` may do in the space by the broker's roles. A guest reads, whatever a role
    /// says; what it sends is judged by its link.
    fn rights_of(&self, principal: PrincipalId) -> BTreeSet<rtk_policy::Right> {
        self.rights_at(principal, self.now())
    }

    fn rights_at(&self, principal: PrincipalId, at: Timestamp) -> BTreeSet<rtk_policy::Right> {
        let mut rights = self.policy.rights_at(principal, at);
        if self.guest(principal).is_some() {
            rights.retain(|right| right.as_str() == rights::READ);
        }
        rights
    }

    /// Which devices `commit` adds are guests: those whose KeyPackage redeemed a join ticket,
    /// which its creator must have consumed and whose link still stands, and further devices of a guest already here. A
    /// member never becomes a guest.
    async fn guests(
        &self,
        txn: &mut P::Txn,
        commit: &MembershipCommit,
        now: Timestamp,
        change: &mut crate::membership::Change,
    ) -> BrokerResult<BTreeMap<DeviceId, crate::wire::Guest>> {
        // Read once for the whole commit: a large one names as many packages as it adds devices.
        #[cfg(feature = "gateway-links")]
        let mut redeemed: Vec<(
            rtk_links::tickets::PackageUse,
            rtk_links::machine::LinkRecord,
        )> = Vec::new();
        #[cfg(feature = "gateway-links")]
        for package in crate::mls::welcome_references(&commit.welcome)
            .map_err(|_| BrokerError::refused(Outcome::Malformed))?
        {
            let package = rtk_links::tickets::package_key(package);
            let Some(held) = txn.get(StateTable::Registers, package).await? else {
                continue;
            };
            let held: rtk_links::tickets::PackageUse = decode(&held)?;
            let row = txn
                .get(StateTable::Registers, held.link_row())
                .await?
                .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
            redeemed.push((held, decode(&row)?));
        }
        #[cfg(not(feature = "gateway-links"))]
        let _ = (txn, change, now);
        let mut guests = BTreeMap::new();
        for certificate in &commit.adds {
            let (principal, device) = (
                certificate.statement.principal,
                certificate.statement.device,
            );
            if let Some(guest) = self.guest(principal) {
                guests.insert(device, guest.clone());
            }
            #[cfg(feature = "gateway-links")]
            for (held, link) in &redeemed {
                let Some(guest) = held
                    .admits(principal, device, link, now)
                    .map_err(|e| BrokerError::from_outcome(&e))?
                else {
                    continue;
                };
                if self.roster.principals().contains(&principal) {
                    return Err(BrokerError::refused(Outcome::NotAdmitted));
                }
                let approved = held
                    .approved()
                    .ok_or_else(|| BrokerError::refused(Outcome::NotAdmitted))?;
                if link.declaration().device != commit.header.statement.sender_device
                    || !commit
                        .consents
                        .iter()
                        .any(|c| approved.matches(&c.statement))
                    || change.guest_uses.contains(approved)
                    || guests.contains_key(&device)
                {
                    return Err(BrokerError::refused(Outcome::NotAdmitted));
                }
                change.guest_uses.push(approved.clone());
                guests.insert(
                    device,
                    crate::wire::Guest {
                        link: guest.link,
                        creator: guest.creator,
                        threads: guest.threads.clone(),
                    },
                );
            }
            // A consent that answers a redemption admits a guest and nobody else (§13.8).
            if !guests.contains_key(&device)
                && commit
                    .consents
                    .iter()
                    .any(|consent| consent.statement.redemption.is_some())
            {
                return Err(BrokerError::refused(Outcome::NotAdmitted));
            }
        }
        Ok(guests)
    }

    /// Open the exchange of a redeemed join ticket, once: what a join request's submission opens,
    /// between the device that redeemed the link and the one that created it, and in a Private
    /// space too. The room hears nothing until the creator admits.
    #[cfg(feature = "gateway-links")]
    async fn open_join_exchange(
        &mut self,
        request: RequestId,
        (requester, requester_device): (PrincipalId, DeviceId),
        (approver, approver_device): (PrincipalId, DeviceId),
        expires: Timestamp,
    ) -> BrokerResult<()> {
        let lease = self.writable().await?;
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let key = join_pending_key(request);
        if txn.get(StateTable::Registers, key).await?.is_some() {
            return Ok(());
        }
        let pending = JoinPending {
            requester,
            requester_device: Some(requester_device),
            approver: Some(approver),
            approver_device: Some(approver_device),
            expires,
            phase: JoinPhase::AwaitApproval,
            responses: BTreeMap::new(),
            handoffs: BTreeMap::new(),
            sealed: Vec::new(),
            readmission: false,
        };
        self.index_exchange(&mut txn, request, &pending, None)
            .await?;
        txn.put(StateTable::Registers, key, encode(&pending)?)
            .await?;
        txn.commit().await?;
        Ok(())
    }

    /// Whether `exchange` still goes on at `now`. Its deadline is for being let in. What follows an
    /// Add is only its delivery, which waits for a requester that is away, while it is a member:
    /// whoever was removed meanwhile gets nothing any more.
    fn exchange_open(&self, exchange: &JoinPending, now: Timestamp) -> bool {
        let deadline = exchange.expires;
        if now < deadline {
            return true;
        }
        let member = exchange
            .requester_device
            .is_some_and(|device| self.roster.member(exchange.requester, device).is_some());
        let delivers = match exchange.phase {
            JoinPhase::Complete => member,
            // A device that asks to be readmitted was in the roster all the time.
            JoinPhase::AwaitWelcome => {
                now < deadline.saturating_add(CONSENT) || member && !exchange.readmission
            }
            JoinPhase::AwaitApproval | JoinPhase::AwaitOffer | JoinPhase::Declined => false,
        };
        delivers && now < deadline.saturating_add(crate::wire::WELCOME_KEPT)
    }

    /// Enter a new exchange in the space's index, making room by dropping lapsed ones, and the
    /// one it `replaces`. A member device has one request open here, so the roster bounds those,
    /// and strangers' requests cannot keep a member out.
    async fn index_exchange(
        &self,
        txn: &mut P::Txn,
        request: RequestId,
        pending: &JoinPending,
        replaces: Option<RequestId>,
    ) -> BrokerResult<()> {
        let now = self.now();
        let index_key = join_pending_index_key();
        let mut active = txn
            .get(StateTable::Registers, index_key)
            .await?
            .map(|bytes| decode::<BTreeMap<RequestId, (Timestamp, bool)>>(&bytes))
            .transpose()?
            .unwrap_or_default();
        let mut over = Vec::from_iter(replaces);
        for (old, _) in active.iter().filter(|(_, (expires, _))| *expires <= now) {
            let held = txn
                .get(StateTable::Registers, join_pending_key(*old))
                .await?
                .map(|bytes| decode::<JoinPending>(&bytes))
                .transpose()?;
            if held.is_none_or(|held| !self.exchange_open(&held, now)) {
                over.push(*old);
            }
        }
        for old in over {
            txn.delete(StateTable::Registers, join_pending_key(old))
                .await?;
            active.remove(&old);
        }
        let limit = self.shared.limits.space_mailbox.min(1024);
        let live = active
            .values()
            .filter(|(expires, live)| *live && now < *expires);
        if !pending.readmission && live.count() >= limit {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        active.insert(request, (pending.expires, true));
        txn.put(StateTable::Registers, index_key, encode(&active)?)
            .await?;
        Ok(())
    }

    /// Whether every device in `adds` belongs to a principal whose join request `caller` approved
    /// and whose offer it has.
    async fn approved(
        &self,
        txn: &mut P::Txn,
        caller: &Caller,
        adds: &[Signed<rtk_proto::DeviceCertificate>],
    ) -> BrokerResult<bool> {
        let Some(bytes) = txn
            .get(StateTable::Registers, join_pending_index_key())
            .await?
        else {
            return Ok(false);
        };
        let now = self.now();
        let mut waiting = BTreeSet::new();
        for (request, (expires, live)) in decode::<BTreeMap<RequestId, (Timestamp, bool)>>(&bytes)?
        {
            if !live || expires <= now {
                continue;
            }
            if let Some(bytes) = txn
                .get(StateTable::Registers, join_pending_key(request))
                .await?
            {
                let pending: JoinPending = decode(&bytes)?;
                if pending.approver == Some(caller.principal)
                    && matches!(pending.phase, JoinPhase::AwaitWelcome)
                {
                    waiting.insert(pending.requester);
                }
            }
        }
        Ok(adds
            .iter()
            .all(|added| waiting.contains(&added.statement.principal)))
    }

    /// How often a principal joins spaces is limited per identity and per org (§13.3), whoever
    /// admits it. Only a join its device signed for, as this broker or its home validated it, is
    /// charged to it, and one signature once: anybody can name a principal in an Add, and whoever
    /// admitted it holds what it signed. The rest of a commit is charged to the committer, once.
    /// Everybody in a commit is charged, or nobody. A further device of a present member is no
    /// join.
    async fn limit_joins(
        &self,
        txn: &mut P::Txn,
        caller: &Caller,
        commit: &MembershipCommit,
        validations: &[Signed<crate::identity_admission::ValidatedAdmission>],
        now: Timestamp,
    ) -> BrokerResult<()> {
        const CATEGORY: &str = "join";
        let members = self.roster.principals();
        let joining: BTreeSet<_> = commit
            .adds
            .iter()
            .map(|added| added.statement.principal)
            .filter(|principal| !members.contains(principal))
            .collect();
        let (limiter, rates) = (&self.shared.limiter, &self.shared.rates);
        let mut checks = Vec::new();
        let mut unsigned = false;
        for principal in joining {
            let signed = validations
                .iter()
                .map(|validation| &validation.statement.permission)
                .find(|permission| permission.statement.principal == principal);
            let Some(permission) = signed else {
                unsigned = true;
                continue;
            };
            let org = permission.statement.org;
            let once = crate::limits::Subject::Permission(rtk_crypto::sha256(&encode(permission)?));
            // A home answers only for principals that are its own.
            let elsewhere = self.shared.kt.entry(principal)?.is_some_and(|entry| {
                entry
                    .credentials
                    .iter()
                    .all(|credential| credential.org != org)
            });
            if elsewhere || limiter.charged(CATEGORY, once.clone(), now) {
                unsigned = true;
                continue;
            }
            let probationary = self
                .shared
                .probationary_at(Some(txn), org, principal)
                .await?;
            let joiner = crate::limits::Subject::Principal(principal);
            checks.extend(rates.shares(joiner, org, probationary, rates.joins));
            // No longer than a join counts: the joiner's device chose how long it is good for.
            let left = permission.statement.expires.saturating_since(now);
            let window = left.as_millis().min(rates.joins.per_ms);
            checks.push((once, crate::config::Rate::new(1, window)));
        }
        if unsigned {
            let adder = crate::limits::Subject::Adder(caller.principal);
            checks.extend(rates.shares(adder, caller.org, caller.probationary, rates.joins));
        }
        if !limiter.allow(CATEGORY, &checks, now) {
            return Err(BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(rates.joins.per_ms),
            });
        }
        Ok(())
    }

    /// Whether a link's use that `caller` reserved with `request` is over. A broker without links
    /// reserves none.
    async fn reservation_ended(
        &self,
        caller: &Caller,
        request: RequestId,
        now: Timestamp,
    ) -> BrokerResult<bool> {
        #[cfg(feature = "gateway-links")]
        {
            rtk_links::tickets::reservation_ended(
                &self.shared.journals.primary,
                self.space,
                request,
                caller.device,
                now,
            )
            .await
            .map_err(|error| BrokerError::from_outcome(&error))
        }
        #[cfg(not(feature = "gateway-links"))]
        {
            let _ = (caller, request, now);
            Ok(false)
        }
    }

    /// The answer about an exchange that is not open. The device whose redemption opened it hears
    /// that it is over, however long it was away: it may never have learned its deadline. Everybody
    /// else hears the same as about one that never was.
    async fn without_exchange(
        &self,
        caller: &Caller,
        request: RequestId,
        polls: bool,
        now: Timestamp,
    ) -> BrokerResult<Accepted> {
        if polls && self.reservation_ended(caller, request, now).await? {
            return Ok(declined());
        }
        Err(BrokerError::not_found())
    }

    /// A join request into a Listed or Unlisted space (§13.9), rate-limited per requester and
    /// per org (§13.3). It lands in the space's admission airlock as a notice; members never
    /// receive it as an instruction.
    async fn join_request(
        &mut self,
        caller: Caller,
        request: rtk_types::RequestId,
        sealed: Vec<u8>,
        response: Option<Vec<u8>>,
        recipient: Option<PrincipalId>,
    ) -> BrokerResult<Accepted> {
        self.shared.journals.require_not_fail_closed()?;
        let now = self.now();
        // A device the roster still holds asks to be readmitted with a fresh leaf after its
        // state was restored (§4.6): its space need not be listed, and its principal is already
        // a member. Its readmitter answers through the same handoff.
        let rejoining = self.member(&caller).is_ok();
        if !self.exists() || self.closure.is_some() {
            return Err(BrokerError::not_found());
        }
        #[cfg(feature = "gateway-links")]
        if sealed.is_empty()
            && response.as_deref() == Some(crate::wire::CANCEL_GUEST)
            && recipient.is_none()
        {
            let lease = self.writable().await?;
            let mut txn = self.begin(lease).await?;
            self.sync(&mut txn).await?;
            if !rtk_links::tickets::withdraw_guest(
                &mut txn,
                self.space,
                request,
                caller.principal,
                caller.device,
            )
            .await?
            {
                return Err(BrokerError::not_found());
            }
            let key = join_pending_key(request);
            if let Some(bytes) = txn.get(StateTable::Registers, key).await? {
                let mut pending: JoinPending = decode(&bytes)?;
                if !pending.asked_by(&caller)
                    || !pending.sealed.is_empty()
                    || pending.readmission
                    || matches!(pending.phase, JoinPhase::Complete | JoinPhase::AwaitWelcome)
                {
                    return Err(BrokerError::not_found());
                }
                pending.phase = JoinPhase::Declined;
                if let Some(creator) = pending.approver_device {
                    pending.responses.insert(creator, DECLINED.to_vec());
                }
                pending.responses.insert(caller.device, DECLINED.to_vec());
                txn.put(StateTable::Registers, key, encode(&pending)?)
                    .await?;
                let index = join_pending_index_key();
                if let Some(bytes) = txn.get(StateTable::Registers, index).await? {
                    let mut active: BTreeMap<RequestId, (Timestamp, bool)> = decode(&bytes)?;
                    active.insert(request, (pending.expires, false));
                    txn.put(StateTable::Registers, index, encode(&active)?)
                        .await?;
                }
            }
            txn.commit().await?;
            return Ok(Accepted {
                seq: None,
                data: None,
            });
        }
        let key = join_pending_key(request);
        // A private space answers an outsider as one that does not exist, whatever it asks
        // (§13.9), unless the outsider has a request open here.
        let hidden = self.policy.visibility == Discoverability::Private && !rejoining;
        let polls = response.is_none() && sealed.is_empty();
        let open = if hidden || polls {
            self.shared
                .journals
                .primary
                .read_register(self.space, key)
                .await?
                .map(|bytes| decode::<JoinPending>(&bytes))
                .transpose()?
        } else {
            None
        };
        if hidden
            && open
                .as_ref()
                .is_none_or(|open| !open.asked_by(&caller) || !self.exchange_open(open, now))
        {
            return self.without_exchange(&caller, request, polls, now).await;
        }
        if polls {
            if self.shared.caller_revoked(&caller).await? {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            let Some(value) = open.filter(|open| self.exchange_open(open, now)) else {
                return self.without_exchange(&caller, request, polls, now).await;
            };
            if !value.asked_by(&caller) && !value.approved_by(&caller) {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            // However far it is, nobody comes in by a use that ended before it was consumed. Its
            // creator may have no way left to say so: until the redeemer answered an invitation,
            // the exchange takes nothing more from the creator.
            #[cfg(feature = "gateway-links")]
            if value.asked_by(&caller)
                && !matches!(value.phase, JoinPhase::Complete | JoinPhase::Declined)
                && value.sealed.is_empty()
                && !value.readmission
                && self.reservation_ended(&caller, request, now).await?
            {
                return Ok(declined());
            }
            return Ok(Accepted {
                seq: None,
                data: value.responses.get(&caller.device).cloned(),
            });
        }
        let lease = self.writable().await?;
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let pending = txn
            .get(StateTable::Registers, key)
            .await?
            .map(|bytes| decode::<JoinPending>(&bytes))
            .transpose()?
            .filter(|held| self.exchange_open(held, now));
        if let Some(response) = response {
            // The frame that carries it is bounded already; it has to fit the one that answers
            // the recipient's poll, too.
            if response.is_empty()
                || response.len() > self.shared.limits.max_frame_bytes.saturating_sub(4096)
            {
                return Err(BrokerError::refused(Outcome::Malformed));
            }
            let Some(mut value) = pending else {
                return Err(BrokerError::not_found());
            };
            let Some(recipient) = recipient else {
                return Err(BrokerError::refused(Outcome::Malformed));
            };
            if value.handoffs.get(&caller.device) == Some(&(recipient, response.clone())) {
                return Ok(Accepted {
                    seq: None,
                    data: None,
                });
            }
            let decline = response == DECLINED;
            value
                .handoffs
                .insert(caller.device, (recipient, response.clone()));
            let requester_device = value.requester_device.ok_or_else(BrokerError::not_found)?;
            let deciding = !value.readmission && value.phase == JoinPhase::AwaitApproval;
            match value.phase {
                JoinPhase::AwaitApproval => {
                    let held = self.rights_of(caller.principal);
                    if self.member(&caller).is_err()
                        || if self.policy.locked() {
                            !value.readmission || !self.policy.lock_permits(value.requester)
                        } else {
                            !holds(&held, rights::INVITE)
                                && (value.readmission || !holds(&held, rights::ADMIT))
                        }
                        || recipient != value.requester
                        || value
                            .approver
                            .is_some_and(|named| named != caller.principal)
                        || value
                            .approver_device
                            .is_some_and(|named| named != caller.device)
                    {
                        return Err(BrokerError::refused(Outcome::PolicyDenied));
                    }
                    value.approver = Some(caller.principal);
                    value.approver_device = Some(caller.device);
                    // The response is opaque to the broker. A decline is still durable in the
                    // requester slot; the requester stops at that terminal handoff, and the
                    // approver cannot overwrite it because the phase has advanced.
                    value.phase = if decline {
                        JoinPhase::Declined
                    } else {
                        JoinPhase::AwaitOffer
                    };
                    value.responses.insert(requester_device, response);
                }
                JoinPhase::AwaitOffer => {
                    let Some(approver_device) = value
                        .approver_device
                        .filter(|_| value.asked_by(&caller) && Some(recipient) == value.approver)
                    else {
                        return Err(BrokerError::refused(Outcome::PolicyDenied));
                    };
                    value.responses.remove(&caller.device);
                    value.responses.insert(approver_device, response);
                    value.phase = if decline {
                        JoinPhase::Declined
                    } else {
                        JoinPhase::AwaitWelcome
                    };
                }
                JoinPhase::AwaitWelcome => {
                    if !value.approved_by(&caller) || recipient != value.requester {
                        return Err(BrokerError::refused(Outcome::PolicyDenied));
                    }
                    value.responses.insert(requester_device, response);
                    value.phase = if decline {
                        JoinPhase::Declined
                    } else {
                        JoinPhase::Complete
                    };
                }
                JoinPhase::Complete | JoinPhase::Declined => {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
            }
            let index_key = join_pending_index_key();
            let mut active = txn
                .get(StateTable::Registers, index_key)
                .await?
                .map(|bytes| decode::<BTreeMap<RequestId, (Timestamp, bool)>>(&bytes))
                .transpose()?
                .unwrap_or_default();
            active.insert(
                request,
                (
                    value.expires,
                    !matches!(value.phase, JoinPhase::Complete | JoinPhase::Declined),
                ),
            );
            txn.put(StateTable::Registers, key, encode(&value)?).await?;
            txn.put(StateTable::Registers, index_key, encode(&active)?)
                .await?;
            if deciding {
                rtk_store::audit::Observation {
                    action: rtk_store::audit::Action::JoinDecision(request, recipient),
                    actor: caller.device,
                    at: now,
                    generation: lease.generation,
                }
                .record(&mut txn)
                .await?;
            }
            txn.commit().await?;
            return Ok(Accepted {
                seq: None,
                data: None,
            });
        }
        if let Some(value) = &pending {
            if value.asked_by(&caller) {
                // The exchange of a redeemed link has no request, and starts none: nobody asks
                // to join a Private space (§13.9).
                if value.sealed.is_empty() && hidden
                    || !value.sealed.is_empty() && value.sealed != sealed
                {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                txn.commit().await?;
                return self
                    .sequence_join_request(caller.principal, request, sealed)
                    .await;
            }
            return Err(BrokerError::refused(Outcome::CasConflict));
        }
        // A device the roster holds is `rejoining`; another device of a member asks like anybody.
        if (!rejoining
            && (self.policy.join_mode == rtk_proto::JoinMode::InviteOnly
                || suspended(
                    &self.policy,
                    txn.get(StateTable::Registers, withdrawn_key()).await?,
                )?))
            || !if rejoining {
                self.shared.limiter.allow_identity(
                    "readmission",
                    &caller,
                    self.shared.rates.readmissions,
                    &self.shared.rates,
                    now,
                )
            } else {
                self.shared.limiter.allow_identity(
                    "join-request",
                    &caller,
                    self.shared.rates.join_requests,
                    &self.shared.rates,
                    now,
                )
            }
        {
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
        if sealed.len() > self.shared.limits.max_frame_bytes / 2 {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        let value = JoinPending {
            readmission: rejoining,
            requester: caller.principal,
            requester_device: Some(caller.device),
            approver: None,
            approver_device: None,
            expires: now.saturating_add(DurationMs::from_millis(
                self.shared.limits.airlock_window_ms,
            )),
            phase: JoinPhase::AwaitApproval,
            responses: BTreeMap::new(),
            handoffs: BTreeMap::new(),
            sealed: sealed.clone(),
        };
        let mut replaces = None;
        if rejoining {
            replaces = txn
                .get(
                    StateTable::Registers,
                    readmission_key(self.roster.slot(caller.principal, caller.device)),
                )
                .await?
                .map(|bytes| decode::<Readmission>(&bytes))
                .transpose()?
                .map(|held| held.request);
            txn.put(
                StateTable::Registers,
                readmission_key(self.roster.slot(caller.principal, caller.device)),
                encode(&Readmission {
                    until: now.saturating_add(READMISSION_WINDOW),
                    request,
                })?,
            )
            .await?;
        }
        self.index_exchange(&mut txn, request, &value, replaces)
            .await?;
        txn.put(StateTable::Registers, key, encode(&value)?).await?;
        txn.commit().await?;
        self.sequence_join_request(caller.principal, request, sealed)
            .await
    }

    /// The registrant's invitation, or the bridge's offer, for one attachment. The bridge is not
    /// a member; the registrant is a member holding `invite` or `admit`.
    async fn bridge_handoff(
        &mut self,
        caller: Caller,
        registration: rtk_types::RegistrationId,
        invitation: Option<Vec<u8>>,
        offer: Option<Vec<u8>>,
        welcome: Option<Vec<u8>>,
        recipient: Option<PrincipalId>,
    ) -> BrokerResult<Accepted> {
        self.shared.journals.require_not_fail_closed()?;
        let now = self.now();
        if !self.exists() {
            return Err(BrokerError::not_found());
        }
        self.require_open()?;
        let lease = self.writable().await?;
        let mut txn = self.begin(lease).await?;
        self.sync(&mut txn).await?;
        let key = bridge_handoff_key(registration);
        let mut state = txn
            .get(StateTable::Registers, key)
            .await?
            .map(|bytes| decode::<BridgeHandoffState>(&bytes))
            .transpose()?
            .filter(|state| state.expires > now);
        match (invitation, offer, welcome) {
            (Some(invitation), None, None) => {
                let rights = self.rights_of(caller.principal);
                if self.member(&caller).is_err()
                    || if self.policy.locked() {
                        !recipient.is_some_and(|id| self.policy.lock_permits(id))
                    } else {
                        !holds(&rights, rights::ADMIT) && !holds(&rights, rights::INVITE)
                    }
                {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                let bridge = recipient.ok_or_else(|| BrokerError::refused(Outcome::Malformed))?;
                if invitation.is_empty() || bridge == caller.principal {
                    return Err(BrokerError::refused(Outcome::Malformed));
                }
                if let Some(old) = &state {
                    if old.registrant != caller.principal
                        || old.bridge != bridge
                        || old.offer.is_some()
                    {
                        return Err(BrokerError::refused(Outcome::CasConflict));
                    }
                    if old.invitation == invitation {
                        return Ok(Accepted {
                            seq: None,
                            data: None,
                        });
                    }
                }
                state = Some(BridgeHandoffState {
                    registrant: caller.principal,
                    bridge,
                    invitation,
                    offer: None,
                    welcome: None,
                    expires: now.saturating_add(crate::wire::BRIDGE_HANDOFF_KEPT),
                });
            }
            (None, Some(offer), None) => {
                let Some(mut old) = state else {
                    return Err(BrokerError::not_found());
                };
                // A probationary identity is no bridge, whoever attaches it (§13.3).
                if old.bridge != caller.principal || caller.probationary || offer.is_empty() {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                if old.offer.as_ref().is_some_and(|held| *held != offer) {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                old.offer = Some(offer);
                state = Some(old);
            }
            (None, None, Some(welcome)) => {
                let Some(mut old) = state else {
                    return Err(BrokerError::not_found());
                };
                if old.registrant != caller.principal || old.offer.is_none() || welcome.is_empty() {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                if old.welcome.as_ref().is_some_and(|held| *held != welcome) {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                old.welcome = Some(welcome);
                state = Some(old);
            }
            _ => return Err(BrokerError::refused(Outcome::Malformed)),
        }
        let Some(state) = state else {
            return Err(BrokerError::not_found());
        };
        let index_key = bridge_handoff_index_key();
        let mut index = txn
            .get(StateTable::Registers, index_key)
            .await?
            .map(|bytes| decode::<BTreeMap<rtk_types::RegistrationId, Timestamp>>(&bytes))
            .transpose()?
            .unwrap_or_default();
        index.retain(|_, expires| *expires > now);
        if !index.contains_key(&registration) && index.len() >= BRIDGE_HANDOFF_LIMIT {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        index.insert(registration, state.expires);
        txn.put(StateTable::Registers, key, encode(&state)?).await?;
        txn.put(StateTable::Registers, index_key, encode(&index)?)
            .await?;
        txn.commit().await?;
        Ok(Accepted {
            seq: None,
            data: None,
        })
    }

    /// What waits for the caller: invitations to attachments that stand when it is the bridge,
    /// offers when it is the registrant. Nothing else about any handoff is visible.
    async fn bridge_handoffs(
        &self,
        caller: &Caller,
        visibility: &crate::session::Visibility,
    ) -> BrokerResult<crate::wire::BridgeHandoffs> {
        if !self.exists() {
            return Err(BrokerError::not_found());
        }
        if self.shared.caller_revoked(caller).await? {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let now = self.now();
        let mut entitled = self.member(caller).is_ok();
        if entitled {
            visibility.established().await;
        }
        rtk_env::failpoints::rendezvous("broker.handoff_scan").await;
        let mut handoffs = crate::wire::BridgeHandoffs::default();
        let index: BTreeMap<rtk_types::RegistrationId, Timestamp> = self
            .shared
            .journals
            .primary
            .read_register(self.space, bridge_handoff_index_key())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        let authority = crate::context::authority(&self.shared);
        for (registration, expires) in index {
            if expires <= now {
                continue;
            }
            let Some(bytes) = self
                .shared
                .journals
                .primary
                .read_register(self.space, bridge_handoff_key(registration))
                .await?
            else {
                continue;
            };
            let state: BridgeHandoffState = decode(&bytes)?;
            if state.expires <= now {
                continue;
            }
            // The invited bridge can see its own exchange before joining,
            // including while it waits for the registrant to answer.
            if state.bridge == caller.principal || state.registrant == caller.principal {
                entitled = true;
                visibility.established().await;
            }
            // An answer for an attachment that was removed would be refused.
            if state.bridge == caller.principal
                && state.offer.is_none()
                && authority
                    .registration_removed(self.space, registration)
                    .await?
                    .is_none()
            {
                handoffs
                    .invitations
                    .push((registration, serde_bytes::ByteBuf::from(state.invitation)));
            }
            let delivered = state.welcome.is_some();
            if state.bridge == caller.principal
                && let Some(welcome) = state.welcome
            {
                handoffs
                    .welcomes
                    .push((registration, serde_bytes::ByteBuf::from(welcome)));
            }
            if state.registrant == caller.principal
                && !delivered
                && let Some(offer) = state.offer
            {
                handoffs
                    .offers
                    .push((registration, serde_bytes::ByteBuf::from(offer)));
            }
        }
        if !entitled {
            return Err(BrokerError::not_found());
        }
        Ok(handoffs)
    }

    async fn sequence_join_request(
        &mut self,
        requester: PrincipalId,
        request: RequestId,
        sealed: Vec<u8>,
    ) -> BrokerResult<Accepted> {
        let notice = Notice::JoinRequest {
            requester,
            request,
            sealed,
        };
        self.sequence_join_notice(notice).await
    }

    async fn sequence_join_notice(&mut self, notice: Notice) -> BrokerResult<Accepted> {
        let key = rtk_proto::DedupKey(rtk_proto::tagged_digest(
            "ratatoskr.broker.join-request",
            &notice,
        )?);
        let seq = self
            .sequence_notices(
                vec![(
                    key,
                    NoticeRecord {
                        legacy_encoding: false,
                        accepted_at: self.now(),
                        epoch: self.state.epoch,
                        notice,
                        burn_proof: None,
                    },
                    None,
                    None,
                )],
                None,
            )
            .await?;
        Ok(Accepted {
            seq: seq.first().map(|slot| slot.seq),
            data: None,
        })
    }

    /// The key of `principal`'s `device`: as this space admitted it, or as the log names it. A
    /// person confirms on any separate device of theirs (§20.1), which need not be in the space.
    async fn own_device_key(
        &self,
        principal: PrincipalId,
        device: DeviceId,
    ) -> BrokerResult<Option<rtk_crypto::VerifyingKey>> {
        if let Some(entry) = self.roster.member(principal, device) {
            return Ok(Some(entry.key()));
        }
        let held = crate::kt::held(&self.shared, principal).await?;
        Ok(held.and_then(|entry| {
            let named = entry.devices.into_iter().find(|held| held.device == device);
            named.map(|certificate| certificate.device_key)
        }))
    }

    /// Journal an execution-evidence event (§10.3): the attempt is acknowledged only once its
    /// append is durable in the independent journal.
    async fn evidence(
        &mut self,
        caller: Caller,
        event: EvidenceEvent,
        approvals_through: Option<Seq>,
    ) -> BrokerResult<AttemptAck> {
        self.member_write(&caller).await?;
        // How an attempt ended is worth knowing also in a space that a restore closed.
        let lease = match &event {
            EvidenceEvent::Attempt(_) => self.writable().await?,
            _ => self.fence().await?,
        };
        let shared = self.shared.clone();
        let now = self.now();
        // A new attempt needs the live claim under the fence: held by this executor, at this
        // generation, and unexpired (§10.3, §14.2). The store's claim mirror carries no expiry.
        let mut live_claim = None;
        let mut reconciliation = None;
        let attempt_id = match &event {
            EvidenceEvent::Attempt(attempt) => {
                let record = &attempt.record().statement;
                if record.executor != caller.device {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                self.require_open()?;
                if attempt.standalone_disclosure() {
                    shared
                        .journals
                        .admit_evidence_signer(self.space, lease, caller.device, caller.key)
                        .await?;
                } else {
                    // The right is judged again at every attempt (§12.1), whatever the executor's
                    // own program checked.
                    let allowed = self
                        .authorize_claim(caller.principal, now)
                        .map_err(|error| rtk_types::HasOutcome::outcome(&error));
                    live_claim = Some((record.request_id, record.claim_generation, allowed));
                }
                record.attempt_id
            }
            EvidenceEvent::Outcome(outcome) => {
                if outcome.statement.executor != caller.device {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                outcome.statement.attempt_id
            }
            EvidenceEvent::Reconciliation(resolution) => {
                if resolution.statement.reconciler != caller.device
                    || resolution
                        .statement
                        .ceremony
                        .as_ref()
                        .is_some_and(|p| p.destination.is_some())
                {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                let role_rights = self.rights_at(caller.principal, now);
                authorize(
                    &shared.registry,
                    caller.principal,
                    &role_rights,
                    rights::RECONCILE,
                    self.space,
                    None,
                    now,
                )?;
                if let Some(proof) = &resolution.statement.ceremony {
                    let key = self
                        .own_device_key(caller.principal, proof.confirmation.statement.device)
                        .await?
                        .ok_or_else(|| BrokerError::refused(Outcome::PolicyDenied))?;
                    resolution
                        .statement
                        .verify_ceremony(self.space, &key)
                        .map_err(|_| BrokerError::refused(Outcome::PolicyDenied))?;
                } else if shared.journals.mode() != crate::ServingMode::Serving {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                reconciliation = Some(resolution.statement.clone());
                shared
                    .journals
                    .admit_evidence_signer(self.space, lease, caller.device, caller.key)
                    .await?;
                resolution.statement.attempt_id
            }
            EvidenceEvent::ApprovalConsumption(_) => {
                // Approval consumption is recorded by the broker's own E1 commit, not submitted.
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
        };
        // A claim is held by a place in the roster, which two people who share a number don't share.
        let holder = self.roster.slot(caller.principal, caller.device);
        let approvals = match &event {
            EvidenceEvent::Attempt(attempt) => attempt.approvals().clone(),
            _ => BTreeSet::new(),
        };
        let consumption = match &event {
            EvidenceEvent::Attempt(attempt) => {
                let record = &attempt.record().statement;
                encode(&(record.request_id, record.time, event.dedup_key()?))?
            }
            _ => Vec::new(),
        };
        let validate = self.session_validation();
        let clock = shared.clock.clone();
        let outcome = shared
            .journals
            .commit_evidence(self.space, lease, &event, move |tx| {
                Box::pin(async move {
                    validate()?;
                    if let Some(record) = reconciliation {
                        return crate::journal::check_reconciliation(tx, &record, clock.now())
                            .await;
                    }
                    let Some((request, generation, allowed)) = live_claim else {
                        return Ok(());
                    };
                    allowed.map_err(rtk_store::StoreError::Refused)?;
                    if !approvals.is_empty() {
                        let bytes = rtk_store::ApplyTxn::get_sequenced(
                            tx,
                            StateTable::Registers,
                            space_state_key(),
                        )
                        .await?
                        .ok_or(rtk_store::StoreError::EvidenceGap)?;
                        let state: SpaceState =
                            rtk_codec::from_slice(&bytes).map_err(crate::journal::store_invalid)?;
                        state.check_approvals_through(approvals_through)?;
                    }
                    for approval in approvals {
                        if rtk_store::ApplyTxn::get(tx, state_key("approval", &approval.0))
                            .await?
                            .is_some_and(|prior| prior != consumption)
                        {
                            return Err(rtk_store::StoreError::Refused(Outcome::PolicyDenied));
                        }
                    }
                    let record: Option<ClaimRecord> = rtk_store::ApplyTxn::get_sequenced(
                        tx,
                        StateTable::Registers,
                        claim_key(request),
                    )
                    .await?
                    .map(|bytes| rtk_codec::from_slice(&bytes))
                    .transpose()
                    .map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?;
                    let now = clock.now();
                    // A holder that has not read the cancellation yet begins nothing new (§14.4).
                    let held = record
                        .filter(|record| {
                            record.closed_at.is_none() && record.cancellation.is_none()
                        })
                        .and_then(|record| record.claim)
                        .is_some_and(|claim| claim.accepts(holder, generation, now));
                    if held {
                        Ok(())
                    } else {
                        Err(rtk_store::StoreError::Fenced)
                    }
                })
            })
            .await?;
        let (position, deduplicated) = match &outcome {
            rtk_store::AppendOutcome::Committed(head) => (head.position, false),
            rtk_store::AppendOutcome::Deduplicated(entry) => (entry.position(), true),
        };
        let reconciliation = if matches!(&event, EvidenceEvent::Reconciliation(_)) {
            Some(
                Signed::sign(
                    rtk_proto::ReconciliationCommit {
                        space: self.space,
                        event: event.dedup_key()?,
                    },
                    shared.keys.signing(),
                )?
                .signature,
            )
        } else {
            None
        };
        let commit = if matches!(&event, EvidenceEvent::Attempt(_)) {
            Some(
                Signed::sign(
                    rtk_proto::AttemptCommit {
                        space: self.space,
                        position,
                        event: event.dedup_key()?,
                    },
                    shared.keys.signing(),
                )?
                .signature,
            )
        } else {
            None
        };
        Ok(AttemptAck {
            commit,
            reconciliation,
            attempt_id,
            position,
            deduplicated,
        })
    }

    /// The authority acknowledgment describes the journal commit, not the
    /// later log append. The durable noticed_through cursor survives restart.
    async fn publish_committed(&mut self) {
        let result = self.publish_notices().await;
        if let Err(error) = self.fenced(result).await {
            // Retry on the actor tick without postponing unrelated deletions.
            note!(
                Warn,
                Step::Journal,
                "authority notice pending",
                space = self.space,
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
        }
    }

    async fn maintain_retention(&mut self) {
        let result = self.expire_content(None).await;
        if let Err(error) = self.fenced(result).await {
            retention::retry(&self.shared, self.space, &error);
        }
        // Even a partially completed scan can have committed burns.
        if self.notices_pending && !self.deposed {
            self.publish_committed().await;
        }
    }

    /// Publish what [`Self::publish_notices`] still owes, if anything.
    async fn settle_notices(&mut self) -> BrokerResult<()> {
        if (self.notices_pending || self.unpublished != 0)
            && self.exists()
            && !self.deposed
            && self.shared.journals.mode() != crate::journal::ServingMode::FailClosed
        {
            // This is committed work, whatever becomes of the caller.
            let session = self.command_session.take();
            let published = self.publish_notices().await;
            self.command_session = session;
            return self.fenced(published).await;
        }
        Ok(())
    }

    /// Under a new lease, publish what the broker before still owed: its journal entries already
    /// name the positions that would be given out next.
    async fn settle_takeover(&mut self) -> BrokerResult<()> {
        // Taken first, because publishing asks for the lease as well.
        if !std::mem::take(&mut self.taken_over) || !self.exists() {
            return Ok(());
        }
        let settled = self.publish_owed().await;
        // After a failure the next use of the lease does all of it again.
        self.taken_over = settled.is_err();
        settled
    }

    async fn publish_owed(&mut self) -> BrokerResult<()> {
        self.notices_pending = true;
        // The broker before may have stopped even before it applied its decision.
        self.shared
            .journals
            .repair(Scope::Space(self.space))
            .await?;
        // What was applied now can have closed the space.
        self.read_gap().await?;
        Box::pin(self.settle_notices()).await
    }

    /// Taking the lease or repairing a settlement can advance the log.
    /// Read under that fence, keeping the session check for the actual append.
    async fn notice_fence(&mut self) -> BrokerResult<SequencerLease> {
        let lease = self.fence().await?;
        self.settle_takeover().await?;
        let mut tx = self
            .shared
            .journals
            .primary
            .sequenced(self.space, lease)
            .await?;
        self.sync(&mut tx).await?;
        Ok(lease)
    }

    /// Where the notice of a decision goes that is committed now, at `now`. The log of a closed
    /// space takes none. If it comes back, that notice goes behind it.
    fn notice_slot(&self, now: Timestamp) -> Option<crate::journal::NoticeSlot> {
        self.state
            .gap
            .is_none()
            .then(|| crate::journal::NoticeSlot {
                seq: Seq(self.state.next_seq.0.saturating_add(self.unpublished)),
                at: self.state.time(now),
            })
    }

    /// The notices that the next decision has to place, because no entry has.
    async fn unplaced(&self) -> BrokerResult<Vec<crate::journal::Placed>> {
        let held = self
            .shared
            .journals
            .primary
            .read_register(self.space, crate::journal::unplaced_key())
            .await?;
        held.map_or_else(|| Ok(Vec::new()), |bytes| decode(&bytes))
    }

    // Archive burns advance the signed feed only. Recording a log slot
    // would let restore publish a notice in a permanently retired space.
    fn burn_slot(&self, now: Timestamp) -> Option<crate::journal::NoticeSlot> {
        self.shared
            .archive_for(self.space)
            .is_none()
            .then(|| self.notice_slot(now))
            .flatten()
    }

    /// Publish outstanding authority notices in journal order, including
    /// any left by a crash. A failed append stays pending for the next tick.
    async fn publish_notices(&mut self) -> BrokerResult<()> {
        if self.state.gap.is_some() || self.shared.archive_for(self.space).is_some() {
            // Only the signed authority feed advances in an archive.
            self.notices_pending = false;
            return Ok(());
        }
        self.notices_pending = true;
        let shared = self.shared.clone();
        let scope = Scope::Space(self.space);
        let applied = shared
            .journals
            .primary
            .applied_head(JournalKind::Authority, scope)
            .await?
            .position;
        let mut from = self.state.noticed_through;
        while from < applied {
            let entries = shared
                .journals
                .authority
                .read_from(scope, from + 1, shared.limits.catch_up_page)
                .await?;
            if entries.is_empty() {
                break;
            }
            let mut notices = Vec::new();
            let mut last = from;
            let entries: Vec<_> = entries
                .iter()
                .take_while(|e| e.position() <= applied)
                .collect();
            let mut said = entries
                .iter()
                .map(|entry| crate::journal::authority_record(entry.body()))
                .collect::<BrokerResult<Vec<_>>>()?;
            shared.journals.prove(scope, &mut said).await?;
            for (entry, (event, mut data)) in entries.into_iter().zip(said) {
                last = entry.position();
                if let rtk_proto::AuthorityEvent::Burn(notice) = &event {
                    // A burn applied by a replay is decided too.
                    rtk_env::failpoint!("broker.before_burn_notice")
                        .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?;
                    crate::succession::burns::project(
                        &shared.audit.past,
                        &shared.journals.former,
                        &shared.keys,
                        entry.head(),
                        notice,
                        &mut data,
                    )?;
                    self.burns.burn(notice.seq);
                }
                let notice = crate::journal::notice_of(scope, event, &data)?;
                if let Some(notice) = notice {
                    notices.push((
                        notice_dedup_key(entry.position())?,
                        NoticeRecord {
                            legacy_encoding: false,
                            accepted_at: data.sequenced_at.unwrap_or_else(|| self.now()),
                            epoch: self.state.epoch,
                            notice,
                            burn_proof: data.burn_proof,
                        },
                        data.notice,
                        Some(entry.position()),
                    ));
                }
            }
            if last == from {
                break;
            }
            self.sequence_notices(notices, Some(last)).await?;
            from = last;
        }
        self.notices_pending = from < applied;
        self.unpublished = 0;
        Ok(())
    }

    /// Append broker notices to the log in one sequenced transaction (advancing
    /// `noticed_through` with them), then fan them out. Each comes with the place its journal entry
    /// names and the position of that entry, if there is one. Returns where they stand.
    async fn sequence_notices(
        &mut self,
        notices: Vec<(
            rtk_proto::DedupKey,
            NoticeRecord,
            Option<crate::journal::NoticeSlot>,
            Option<u64>,
        )>,
        noticed_through: Option<u64>,
    ) -> BrokerResult<Vec<crate::journal::NoticeSlot>> {
        let lease = self.writable().await?;
        let mut txn = self.begin(lease).await?;
        let mut state = self.sync(&mut txn).await?;
        let mut sequenced = Vec::new();
        let mut places = Vec::new();
        let mut unplaced = Vec::new();
        for (key, mut notice, slot, decision) in notices {
            // An acknowledgment and its resulting tombstone share one decision time.
            notice.accepted_at = match slot {
                // As its journal entry says, so that a restore can sign the same again.
                Some(slot) if slot.seq == state.next_seq => {
                    state.stamp(slot.at);
                    slot.at
                }
                _ => state.stamp(notice.accepted_at),
            };
            notice.epoch = state.epoch;
            let record = LogRecord::Notice(notice);
            let item = txn.append_ciphertext(key, record.encode()?).await?;
            // An earlier publication keeps the time it gave.
            let at = match item.seq < state.next_seq {
                true => LogRecord::decode(&item.ciphertext)?.accepted_at(),
                false => record.accepted_at(),
            };
            let place = crate::journal::NoticeSlot { seq: item.seq, at };
            places.push(place);
            if item.seq == state.next_seq {
                if slot.is_none() && decision.is_some() {
                    unplaced.push(crate::journal::Placed {
                        decision,
                        slot: place,
                    });
                }
                // Realign together with the policy notice, including the checkpoint
                // version that makes every actor reload under the fence.
                if let LogRecord::Notice(NoticeRecord {
                    notice: Notice::Policy(policy) | Notice::Floor { policy, .. },
                    accepted_at,
                    ..
                }) = &record
                    && let Some(bytes) = txn.get(StateTable::Registers, wake_history_key()).await?
                {
                    let mut history: rtk_wake::WakeHistory = decode(&bytes)?;
                    history.realign(*accepted_at, |sender| {
                        policy
                            .wake_limits_at(sender, *accepted_at)
                            .map_or(rtk_wake::ROLE_WINDOW, |limits| limits.window())
                    });
                    txn.put(StateTable::Registers, wake_history_key(), encode(&history)?)
                        .await?;
                    state.wake_seq = Some(item.seq);
                }
                if let LogRecord::Notice(NoticeRecord { notice, .. }) = &record
                    && let Some(at) = match notice {
                        Notice::Burn(burn) => Some(crate::compact::notice_key(burn.seq)),
                        Notice::Acknowledged { target, .. } => {
                            Some(crate::compact::receipts_key(target.seq))
                        }
                        _ => None,
                    }
                {
                    txn.put(StateTable::Registers, at, encode(&item.seq)?)
                        .await?;
                }
                state.next_seq = Seq(item.seq.0 + 1);
                self.queue_pointers(&mut txn, &record, item.seq, DeviceId::from_bytes([0; 16]))
                    .await?;
                sequenced.push((item.seq, item.generation, record));
            } else if item.seq > state.next_seq {
                return Err(BrokerError::Failed(
                    "store sequence diverged from the sequencer",
                ));
            }
        }
        if let Some(through) = noticed_through {
            state.noticed_through = state.noticed_through.max(through);
        }
        if !unplaced.is_empty() {
            let key = crate::journal::unplaced_key();
            let mut held: Vec<crate::journal::Placed> = txn
                .get(StateTable::Registers, key)
                .await?
                .map_or_else(|| Ok(Vec::new()), |bytes| decode(&bytes))?;
            held.append(&mut unplaced);
            txn.put(StateTable::Registers, key, encode(&held)?).await?;
        }
        txn.put(StateTable::Registers, space_state_key(), encode(&state)?)
            .await?;
        if let Err(error) = txn.commit().await {
            if matches!(error, rtk_store::StoreError::CommitUnknown) {
                // A maintenance retry can find noticed_through already advanced
                // and no new item to fan out. Wake readers of the committed log now.
                self.recover_publication(lease).await;
            }
            return Err(error.into());
        }
        self.state = state;
        for (seq, generation, record) in sequenced {
            self.publish(seq, generation, record).await;
        }
        Ok(places)
    }

    /// Hand a committed item to the fan-out (bounded; the sequencer machine's schedule keeps the
    /// backlog under the queue limit, so this waits only briefly).
    async fn publish(&mut self, seq: Seq, generation: Generation, record: LogRecord) {
        self.route(seq, generation, record, false).await;
    }

    async fn route(
        &mut self,
        seq: Seq,
        generation: Generation,
        record: LogRecord,
        cursor_unwoken: bool,
    ) {
        let item = Committed {
            cursor_unwoken,
            seq,
            generation,
            burns: self.burns.count(),
            record,
        };
        if self
            .fanout
            .send(Fanout::Item(Box::new(item)))
            .await
            .is_err()
        {
            note!(
                Warn,
                Step::Delivery,
                "fan-out stopped; subscribers catch up by cursor",
                space = self.space
            );
        }
    }
}

fn ack(outcome: &rtk_store::AppendOutcome) -> AuthorityAck {
    match outcome {
        rtk_store::AppendOutcome::Committed(head) => AuthorityAck {
            position: head.position,
            deduplicated: false,
        },
        rtk_store::AppendOutcome::Deduplicated(entry) => AuthorityAck {
            position: entry.position(),
            deduplicated: true,
        },
    }
}

/// Renewal ownership starts at acquisition, before the first fallible store
/// operation, and moves to the actor only after initial evidence replay.
pub(crate) struct SpaceLease<P, J> {
    shared: Arc<Shared<P, J>>,
    space: SpaceId,
    pub(crate) lease: SequencerLease,
}

impl<P, J> Drop for SpaceLease<P, J> {
    fn drop(&mut self) {
        self.shared
            .leases
            .release_if_held(Scope::Space(self.space), self.lease);
    }
}

/// Acquire `space`'s sequencer lease and advance every store's fence to it (§18.3, §19).
pub(crate) async fn acquire_space_lease<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
) -> BrokerResult<SpaceLease<P, J>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Space(space);
    let journals = &shared.journals;
    // The primary can know later leases than both journals, which a partner returned.
    let fenced = journals
        .authority
        .head(scope)
        .await?
        .generation
        .max(journals.evidence.head(scope).await?.generation)
        .max(journals.primary.generation(space).await?);
    let lease = shared.leases.acquire(scope, fenced).await?;
    let owned = SpaceLease {
        shared: shared.clone(),
        space,
        lease,
    };
    journals.primary.ensure_space(space).await?;
    journals
        .primary
        .advance_generation(space, lease.generation, lease.holder)
        .await?;
    journals
        .authority
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    journals
        .evidence
        .advance_generation(scope, lease.generation, lease.holder)
        .await?;
    Ok(owned)
}

/// What the actor hands the fan-out.
pub(crate) enum Fanout {
    CatchUp,
    Item(Box<Committed>),
    Subscribe(SessionId, Recipient, std::sync::Weak<Subscriber>),
    Remove(DeviceId),
}

/// A committed item awaiting fan-out.
pub(crate) struct Committed {
    cursor_unwoken: bool,
    seq: Seq,
    generation: Generation,
    /// The space's burn count at the commit.
    burns: u64,
    record: LogRecord,
}

/// The space's fan-out: sign each item's recipient-class frames once on the compute pool, then
/// offer the shared item to every subscriber. Every item goes to every subscriber, which picks
/// its own frame, so subscriptions see contiguous sequence numbers.
async fn fanout_task<P, J>(
    shared: Arc<Shared<P, J>>,
    space: SpaceId,
    mut rx: mpsc::Receiver<Fanout>,
    drained: Arc<AtomicUsize>,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut subscribers: BTreeMap<SessionId, (Recipient, std::sync::Weak<Subscriber>)> =
        BTreeMap::new();
    while let Some(command) = rx.recv().await {
        match command {
            Fanout::CatchUp => {
                subscribers
                    .retain(|_, (_, subscriber)| subscriber.upgrade().is_some_and(|s| s.cursor()));
            }
            Fanout::Subscribe(id, recipient, subscriber) => {
                subscribers.retain(|_, (_, s)| s.strong_count() != 0);
                subscribers.insert(id, (recipient, subscriber));
            }
            Fanout::Remove(device) => {
                subscribers.retain(|_, (recipient, _)| recipient.slot != device);
            }
            Fanout::Item(committed) => {
                // A slow fan-out (tests slow it here) backs accepted messages up against the
                // space's queue limit, past which senders get `overloaded` (§15.2).
                let _ = rtk_env::failpoint!("broker.before_fanout");
                rtk_env::failpoints::rendezvous("broker.before_fanout").await;
                // Only accepted sends and membership commits enter the backlog.
                let scheduled = !matches!(committed.record, LogRecord::Notice(_));
                let cursor_unwoken = committed.cursor_unwoken;
                match sign_item(&shared, space, *committed).await {
                    Ok(item) => {
                        let item = Arc::new(item);
                        subscribers.retain(|_, (recipient, subscriber)| {
                            let Some(subscriber) = subscriber.upgrade() else {
                                return false;
                            };
                            if matches!(&*item.record, LogRecord::Notice(n) if matches!(n.notice, Notice::SecretRevoked(_)))
                                && let Some(federation) = &shared.federation
                            {
                                federation.hurry_end(*recipient, subscriber.session, &item);
                            }
                            let unwoken = matches!(item.record.as_ref(), LogRecord::Message(m)
                                if !m.grants.contains_key(&recipient.principal));
                            if cursor_unwoken && unwoken {
                                subscriber.cursor()
                            } else {
                                subscriber.offer(&item)
                            }
                        });
                    }
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Delivery,
                            "fan-out signing failed; subscribers catch up",
                            space,
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                        rtk_env::failpoints::rendezvous("broker.sign_failed").await;
                        subscribers.retain(|_, (_, subscriber)| {
                            subscriber.upgrade().is_some_and(|s| s.cursor())
                        });
                    }
                }
                if scheduled {
                    drained.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
    }
}

/// Sign every recipient class's frame of a committed item on the compute pool.
async fn sign_item<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    committed: Committed,
) -> BrokerResult<LiveItem>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    rtk_env::failpoint!("broker.sign_item").map_err(|_| BrokerError::Failed("fan-out signing"))?;
    let record = Arc::new(committed.record);
    let keys = shared.keys.clone();
    let job_record = record.clone();
    let (seq, generation, burns) = (committed.seq, committed.generation, committed.burns);
    let (frames, joins) = run_compute(shared, move || {
        let signer = keys.signer();
        let mut frames = BTreeMap::new();
        for class in classes(&job_record) {
            if let Some(frame) = frame(&signer, space, seq, generation, &job_record, class)? {
                frames.insert(class, frame);
            }
        }
        // Share the ciphertext even when every target has a different signed proof.
        let mut joins = BTreeMap::new();
        if let LogRecord::Message(m) = &*job_record
            && !m.joins.is_empty()
        {
            let message = rtk_types::MessageRef {
                space,
                seq,
                header_digest: m.header.digest()?,
            };
            for (&recipient, &level) in &m.joins {
                joins.insert(
                    recipient,
                    signer.join(message, recipient, level, m.wake_window)?,
                );
            }
        }
        Ok((frames, joins))
    })
    .await?;
    Ok(LiveItem {
        joins,
        space,
        seq,
        burns,
        record,
        frames,
    })
}

/// Run a CPU-bound job on the compute pool (never on the I/O executor, §15.1). A saturated pool
/// is retried briefly, then reported as `overloaded`.
pub(crate) async fn run_compute<P, J, T, F>(shared: &Shared<P, J>, job: F) -> BrokerResult<T>
where
    F: Fn() -> BrokerResult<T> + Send + Sync + 'static,
    T: Send + 'static,
{
    let job = Arc::new(job);
    for attempt in 0..20u64 {
        let work = job.clone();
        match shared.journals.compute().submit(move || work()) {
            Ok(pending) => return pending.await?,
            Err(rtk_crypto::PoolError::Saturated) => {
                tokio::time::sleep(std::time::Duration::from_millis(1 + attempt * 2)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(BrokerError::Overloaded {
        retry_after: DurationMs::from_millis(shared.limits.retry_after_ms),
    })
}

/// Apply a force-close from the authority journal under the space fence (§14.4, §19). Replay also creates the terminal row when an older primary lacks its message history.
pub(crate) async fn apply_force_close<T: rtk_store::ApplyTxn>(
    tx: &mut T,
    notice: HeaderDigest,
    result: &crate::request_control::ForceClosed,
) -> rtk_store::StoreResult<()> {
    use crate::journal::{store_encode, store_invalid};
    let timeline_key = crate::closure::request_key(result.record.request);
    let mut timeline: rtk_retention::request::RequestTimeline = tx
        .get_sequenced(StateTable::Registers, timeline_key)
        .await?
        .map(|bytes| rtk_codec::from_slice(&bytes))
        .transpose()
        .map_err(store_invalid)?
        .unwrap_or_default();
    timeline.linked(notice, result.record.at);
    tx.put_sequenced(
        StateTable::Registers,
        timeline_key,
        store_encode(&timeline)?,
    )
    .await?;
    tx.put_sequenced(
        StateTable::Registers,
        crate::retention_policy::deadline_key(),
        store_encode(&Some(Timestamp::UNIX_EPOCH))?,
    )
    .await?;
    let key = claim_key(result.record.request);
    let mut record: ClaimRecord = tx
        .get_sequenced(StateTable::Registers, key)
        .await?
        .map(|bytes| rtk_codec::from_slice(&bytes))
        .transpose()
        .map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?
        .unwrap_or_default();
    record.closed_at.get_or_insert(result.record.at);
    tx.put_sequenced(
        StateTable::Registers,
        key,
        rtk_codec::to_vec(&record).map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?,
    )
    .await?;
    if let Some(mut claim) = tx.claim(result.record.request).await? {
        claim
            .closed_at
            .get_or_insert(result.record.at.max(claim.claimable_at));
        tx.put_claim(claim).await?;
    }
    tx.put_sequenced(
        StateTable::Registers,
        crate::request_control::key(result.record.request),
        rtk_codec::to_vec(result).map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?,
    )
    .await
}
