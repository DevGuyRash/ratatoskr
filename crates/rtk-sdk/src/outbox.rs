//! The offline outbox (§5, §5.1): every send is durably queued first, prepared (header signed,
//! body sealed under MLS) when its space has no pending commit, and retried with the same
//! idempotency key until the broker accepts it, so reconnecting never duplicates a send.
//!
//! The idempotency key is drawn when the message is composed and doubles as the outbox ID; the
//! broker deduplicates on `(sender device, space, request, key)` (§10.1). A prepared header is
//! never re-signed: a retry resends the same header, and an `epoch-stale` refusal re-encrypts the
//! same header under the current epoch.

use std::collections::BTreeSet;

use rtk_crypto::{ContentCommitment, EffectKey, FrankingKey};
use rtk_env::log::{Step, note};
use rtk_mls::Group;
use rtk_proto::{
    AncestryDigest, Audience, BudgetClaim, CapabilityRef, DerivativePolicy, HeaderBurnClass,
    IdempotencyKey, Locator, Mention, Payload, PublicHeader, Quote, SealedBody, SendMessage,
    Signed, SignedAnnotation, SignedHeader, SizeBucket, StateChange,
};
use rtk_types::{
    EffectClass, Generation, HasOutcome, Kind, MessageRef, OpClass, Outcome, PrincipalId,
    RequestId, Seq, SpaceId, ThreadId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::endpoint::{Ctx, Endpoint, with_space_mls};
use crate::error::{Result, SdkError};
use crate::receive::verdict;
use crate::space::{self, SpaceRecord};
use crate::store::{Tx, kind};

/// An outbox entry's ID; it is also the send's idempotency key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutboxId(pub [u8; 16]);

#[derive(Serialize, Deserialize)]
struct Submission {
    intent: [u8; 32],
    outbox: OutboxId,
}

const SUBMISSIONS: &str = "surface-submission";

fn submission_key(ctx: &Ctx<'_>, space: SpaceId, key: RequestId) -> Vec<u8> {
    let mut at = ctx.inner.device.as_bytes().to_vec();
    at.extend_from_slice(space.as_bytes());
    at.extend_from_slice(key.as_bytes());
    at
}

/// Look up the first submission before validation or token issuance for a retry. Queueing
/// still repeats this check inside its write transaction to serialize concurrent callers.
pub(crate) fn replay_idempotent(
    ctx: &Ctx<'_>,
    space: SpaceId,
    key: RequestId,
    intent: [u8; 32],
) -> Result<Option<OutboxId>> {
    submission(ctx, space, key, intent, false)
}

// Only a saved relay can replace a definitively refused submission. The
// custodian has already bound its ciphertext and debit to this request.
pub(crate) fn submission(
    ctx: &Ctx<'_>,
    space: SpaceId,
    key: RequestId,
    intent: [u8; 32],
    retry_relay: bool,
) -> Result<Option<OutboxId>> {
    let Some(previous) = ctx
        .tx
        .get::<Submission>(SUBMISSIONS, &submission_key(ctx, space, key))?
    else {
        return Ok(None);
    };
    if previous.intent != intent {
        return Err(Outcome::CasConflict.into());
    }
    let entry = load(ctx.tx, previous.outbox)?
        .ok_or_else(|| crate::store::missing("submitted outbox entry"))?;
    if let EntryState::Failed(outcome) = entry.state {
        if retry_relay && !matches!(outcome, Outcome::OutcomeUnknown { .. }) {
            return Ok(None);
        }
        return Err(outcome.into());
    }
    Ok(Some(previous.outbox))
}

/// Atomically bind a surface retry key to the original outbox entry. The surface hashes its
/// complete canonical intent, so a changed retry cannot silently reuse the first message.
pub(crate) fn submit_idempotent(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    key: RequestId,
    intent: [u8; 32],
    submit: impl FnOnce(&mut Ctx<'_>) -> Result<OutboxId>,
) -> Result<OutboxId> {
    if let Some(previous) = replay_idempotent(ctx, space, key, intent)? {
        return Ok(previous);
    }
    let outbox = submit(ctx)?;
    ctx.tx.put(
        SUBMISSIONS,
        &submission_key(ctx, space, key),
        &Submission { intent, outbox },
    )?;
    Ok(outbox)
}

impl OutboxId {
    pub(crate) fn key(&self) -> IdempotencyKey {
        IdempotencyKey(self.0)
    }
}

/// Where an outbox entry stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxStatus {
    /// Durably queued, not yet prepared or not yet accepted (`durably-queued`).
    Queued,
    /// Durably queued, and not sealed or sent until what the outcome names is resolved:
    /// `verification-stale` until a comparison verifies the space again (§7.7), or
    /// `ceremony-required` until its author decides about what was written before a space became
    /// public (§6.2). It then leaves without being queued again.
    Held(Outcome),
    /// Accepted and sequenced by the broker.
    Accepted {
        /// The sequence number the broker assigned.
        seq: Seq,
    },
    /// Automatic sends stopped with this typed outcome. `outcome-unknown` retains the
    /// immutable prepared entry and can still be resolved by authenticated acceptance.
    Failed(Outcome),
}

/// A message to send. Everything sealed (reply, quote, mentions, locators, payload) stays in
/// the sealed body; the header carries only what the broker enforces or routes on (§6.3).
pub struct Compose {
    /// Explicit consumed inputs for authenticated taint/retention propagation (§14.8).
    pub derived_from: BTreeSet<MessageRef>,
    /// Separately keyed ciphertext uploads prepared for this exact space.
    pub attachments: Vec<crate::PreparedAttachment>,
    /// The space.
    pub space: SpaceId,
    /// The thread.
    pub thread: ThreadId,
    /// The typed content.
    pub payload: Payload,
    /// The replied-to message (same space only).
    pub reply_to: Option<MessageRef>,
    /// A quote of the replied-to message.
    pub quote: Option<Quote>,
    /// Whether a reply leaves without a person behind it (§6.7 rule 6). `None` lets the endpoint
    /// decide: an agent's reply to anyone but a human is automatic.
    pub automatic: Option<bool>,
    /// Mentions with their text ranges.
    pub mentions: Vec<Mention>,
    /// Expand an explicit wake to all eligible members of the mentioned role.
    pub multicast: bool,
    /// Locators carried as references.
    pub refs: Vec<Locator>,
    /// The author's derivative restriction.
    pub derivative_policy: DerivativePolicy,
    /// Who receives it.
    pub audience: Audience,
    /// The wake level asked for and whom to wake.
    pub wake: WakeLevel,
    /// The principals to wake (a subset of the audience; empty when `wake` is `none`).
    pub wake_targets: BTreeSet<PrincipalId>,
    /// Burn triggers; `None` takes the space default.
    pub burn: Option<HeaderBurnClass>,
    /// Those of `burn` that come from the messages this one is made of. They are no choice of the
    /// sender's, so the space's list of triggers its members may choose does not apply to them.
    pub(crate) inherited: rtk_types::BurnClass,
    pub(crate) parent_constraints: Vec<u8>,
    /// The extension that made the content (§16.2c); it lowers the trust floor to the lowest.
    pub(crate) extension: Option<rtk_proto::ExtensionOrigin>,
    /// Message-level tightening of the enclosing thread/space envelope (PRD §8.2).
    pub retention: Option<rtk_types::RetentionClass>,
    /// The request lineage and authority, for typed requests and their results.
    pub request: Option<RequestHeader>,
    /// A claim or request-state transition, with its fencing generation.
    pub state_change: Option<(StateChange, Generation)>,
    /// The budget claimed.
    pub budget_claim: Option<BudgetClaim>,
}

impl Compose {
    /// A plain message of `payload` in `thread`.
    pub fn new(space: SpaceId, thread: ThreadId, payload: Payload) -> Self {
        Compose {
            derived_from: BTreeSet::new(),
            attachments: Vec::new(),
            space,
            thread,
            payload,
            reply_to: None,
            quote: None,
            automatic: None,
            mentions: Vec::new(),
            multicast: false,
            refs: Vec::new(),
            derivative_policy: DerivativePolicy::default(),
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
            burn: None,
            inherited: rtk_types::BurnClass::default(),
            parent_constraints: Vec::new(),
            extension: None,
            retention: None,
            request: None,
            state_change: None,
            budget_claim: None,
        }
    }

    /// Burn as the messages this one is made of do.
    pub(crate) fn inherit(&mut self, burn: HeaderBurnClass) {
        self.inherited = burn.triggers.clone();
        self.burn = Some(burn);
    }
}

/// The request identity, lineage and authority a request-related message carries.
pub struct RequestHeader {
    /// The request.
    pub request_id: RequestId,
    /// Its parent; none for a root request.
    pub parent: Option<(RequestId, AncestryDigest, u32)>,
    /// The coarse operation class the registry gives the operation.
    pub op_class: OpClass,
    /// The effect class (requests only).
    pub effect_class: Option<EffectClass>,
    /// The capability token authorizing it.
    pub capability: Option<CapabilityRef>,
    /// The request's `effect_key`, for E2/E3 operations.
    pub effect_key: Option<EffectKey>,
}

/// The header fields fixed when a message is composed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SendMeta {
    pub thread: ThreadId,
    pub kind: Kind,
    pub op_class: OpClass,
    pub request_id: RequestId,
    pub parent_request: Option<RequestId>,
    pub ancestry_digest: AncestryDigest,
    pub hop_count: u32,
    pub claimed_state_change: Option<StateChange>,
    pub claim_generation: Generation,
    pub audience: Audience,
    pub wake_requested: WakeLevel,
    pub wake_targets: BTreeSet<PrincipalId>,
    pub budget_claim: Option<BudgetClaim>,
    pub burn_class: HeaderBurnClass,
    pub effect_class: Option<EffectClass>,
    pub capability_ref: Option<CapabilityRef>,
}

/// What an outbox entry carries besides its body.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum EntryKind {
    /// An application message.
    Message,
    /// An MLS commit, prepared when it was created; merged when the broker accepts it.
    Commit(Box<space::CommitPurpose>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum EntryState {
    Queued,
    Prepared {
        header: SignedHeader,
        #[serde(with = "serde_bytes")]
        mls: Vec<u8>,
        generation: u64,
    },
    Accepted {
        seq: Seq,
        annotation: Box<SignedAnnotation>,
        header: SignedHeader,
    },
    Failed(Outcome),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct OutboxEntry {
    pub id: OutboxId,
    pub space: SpaceId,
    pub order: u64,
    pub created_at: Timestamp,
    pub meta: SendMeta,
    pub kind: EntryKind,
    pub state: EntryState,
}

impl OutboxEntry {
    /// Whether it was neither accepted nor given up.
    pub fn waits(&self) -> bool {
        matches!(self.state, EntryState::Queued | EntryState::Prepared { .. })
    }

    pub fn status(&self) -> OutboxStatus {
        match &self.state {
            EntryState::Queued | EntryState::Prepared { .. } => OutboxStatus::Queued,
            EntryState::Accepted { seq, .. } => OutboxStatus::Accepted { seq: *seq },
            EntryState::Failed(outcome) => OutboxStatus::Failed(outcome.clone()),
        }
    }
}

/// What the broker reported of an entry's wake, by outbox ID.
pub(crate) const WAKE_OUTCOME: &str = "outbox-wake-outcome";
/// Keep the broker's word on the wake of an entry it accepted (§11.2: nothing is reduced silently).
pub(crate) fn note_wake(tx: &Tx<'_>, id: OutboxId, outcome: Option<Outcome>) -> Result<()> {
    match outcome {
        Some(outcome) => tx.put(WAKE_OUTCOME, &id.0, &outcome),
        None => Ok(()),
    }
}

/// Why the wake an accepted entry asked for was not granted as asked (§11.2), or `None`.
pub(crate) fn wake_outcome(tx: &Tx<'_>, id: OutboxId) -> Result<Option<Outcome>> {
    // The explanation travels outside the signed annotation and can also be
    // missing when acceptance was recovered from the feed.
    let Some(entry) = load(tx, id)? else {
        return Ok(None);
    };
    let EntryState::Accepted {
        annotation, header, ..
    } = entry.state
    else {
        return Ok(None);
    };
    if crate::activation::wake_summary(tx, annotation.statement.message_ref())?.1 {
        return Ok(Some(Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RecipientPolicy),
        }));
    }
    let granted = annotation.statement.wake_granted;
    if granted >= header.statement.wake_requested {
        return Ok(None);
    }
    let missing = Some(rtk_types::WakeReason::Unreported);
    Ok(Some(match tx.get(WAKE_OUTCOME, &id.0)? {
        Some(outcome @ Outcome::WakeDowngraded { reason: Some(_) }) => outcome,
        Some(outcome @ Outcome::WakeDenied { reason: Some(_) }) if granted == WakeLevel::None => {
            outcome
        }
        _ if granted == WakeLevel::None => Outcome::WakeDenied { reason: missing },
        _ => Outcome::WakeDowngraded { reason: missing },
    }))
}

pub(crate) fn effective_wake(
    tx: &Tx<'_>,
    annotation: &rtk_proto::DeliveryAnnotation,
) -> Result<WakeLevel> {
    Ok(
        crate::activation::wake_summary(tx, annotation.message_ref())?
            .0
            .map_or(annotation.wake_granted, |level| {
                level.min(annotation.wake_granted)
            }),
    )
}

pub(crate) fn entry_key(space: SpaceId, order: u64) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(&order.to_be_bytes());
    key
}

pub(crate) fn load(tx: &Tx<'_>, id: OutboxId) -> Result<Option<OutboxEntry>> {
    let Some(key) = tx.get::<Vec<u8>>(kind::OUTBOX_ID, &id.0)? else {
        return Ok(None);
    };
    tx.get(kind::OUTBOX, &key)
}

pub(crate) fn store(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<()> {
    let key = entry_key(entry.space, entry.order);
    if !matches!(entry.state, EntryState::Prepared { .. }) {
        tx.delete(STALE, &entry.id.0)?;
        tx.delete(COMMIT_BASIS, &entry.id.0)?;
    }
    tx.put(kind::OUTBOX, &key, entry)?;
    tx.put(kind::OUTBOX_ID, &entry.id.0, &key)?;
    // Open entries are indexed, so sending never reads the accepted history.
    if matches!(
        entry.state,
        EntryState::Queued | EntryState::Prepared { .. }
    ) {
        tx.put(kind::OUTBOX_OPEN, &key, &())
    } else {
        if matches!(entry.state, EntryState::Failed(_))
            && let Some(bytes) = body(tx, entry)?
        {
            crate::derivation::forget_draft(tx, &crate::store::stored_body(&bytes)?)?;
            // Its source is gone, and what was made of it goes too (§8.5).
            if matches!(entry.state, EntryState::Failed(Outcome::TargetBurned))
                && !tx.exists(UNANSWERED, &key)?
            {
                forget_body(tx, entry.id.key())?;
            }
        }
        if matches!(entry.state, EntryState::Accepted { .. }) {
            tx.delete(UPLOADED_TO, &entry.id.0)?;
        }
        crate::attachment::forget_unsent(tx, entry.space, entry.id)?;
        if entry.meta.kind == Kind::Approval {
            tx.delete(crate::approval::REQUIRED_PROOF, &entry.id.0)?;
        }
        tx.delete(kind::OUTBOX_REDACTED, &entry.id.0)?;
        if !tx.exists(UNANSWERED, &key)? {
            tx.delete(LOST_QUOTE, &entry.id.0)?;
        }
        if entry.meta.kind == Kind::Control {
            crate::consent::settled(tx, entry)?;
        }
        if entry.meta.kind == Kind::Control {
            tx.delete(CALL_START, &entry.id.0)?;
        }
        crate::transmission::settled(tx, entry.id)?;
        tx.delete(kind::OUTBOX_OPEN, &key)
    }
}

/// Put `entries`, which are all queued, into the places they hold together, in the order given. This
/// alone changes an entry's place. Its text lies beside it under that place, where [`store`] leaves
/// whatever is there, so entry and text move as one, and every text is read before any is written.
fn rearrange(tx: &Tx<'_>, entries: Vec<OutboxEntry>) -> Result<()> {
    let mut places: Vec<_> = entries.iter().map(|entry| entry.order).collect();
    places.sort_unstable();
    let mut moved = Vec::with_capacity(entries.len());
    for (mut entry, place) in entries.into_iter().zip(places) {
        let text = body(tx, &entry)?;
        entry.order = place;
        moved.push((entry, text));
    }
    for (entry, text) in moved {
        tx.put_with_secret(
            kind::OUTBOX,
            &entry_key(entry.space, entry.order),
            &entry,
            text.as_ref().map(|text| text.as_slice()),
        )?;
        store(tx, &entry)?;
    }
    Ok(())
}

pub(crate) fn body(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<Option<Zeroizing<Vec<u8>>>> {
    tx.get_secret(kind::OUTBOX, &entry_key(entry.space, entry.order))
}

/// Update an unsealed draft before committing to its bytes (§6.6, §7.5).
pub(crate) fn replace_queued_body(tx: &Tx<'_>, entry: &OutboxEntry, bytes: &[u8]) -> Result<()> {
    if !matches!(entry.state, EntryState::Queued) {
        return Err(Outcome::CasConflict.into());
    }
    tx.put_with_secret(
        kind::OUTBOX,
        &entry_key(entry.space, entry.order),
        entry,
        Some(bytes),
    )
}

/// The body of a queued or prepared message, which this endpoint keeps for sending until the
/// broker accepts it. Storage that does not return it has failed: a fault of this endpoint,
/// which the pass over the outbox reports for the client to count (§10.1: retries are bounded),
/// and never a verdict on the message. Only a burn recorded for the entry, of the source a draft
/// derived from, makes it burned.
pub(crate) fn pending_body(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<Zeroizing<Vec<u8>>> {
    crate::store::kept(body(tx, entry)?, "queued message body", || {
        Ok(tx.exists("derived-burn-pending", &entry.id.0)?
            || tx.exists(kind::OUTBOX_REDACTED, &entry.id.0)?)
    })
}

/// Drop the body an outbox entry kept for sending: once the message is sequenced its only
/// plaintext copy is the history's, so a burn there is the burn of every copy.
pub(crate) fn forget_body(tx: &Tx<'_>, key: rtk_proto::IdempotencyKey) -> Result<()> {
    if let Some(entry) = load(tx, OutboxId(key.0))? {
        if let Some(bytes) = body(tx, &entry)? {
            crate::burn::forget_pending(tx, entry.id, &crate::store::stored_body(&bytes)?)?;
        }
        tx.clear_secret(kind::OUTBOX, &entry_key(entry.space, entry.order))?;
    }
    Ok(())
}

/// The excerpt a waiting body lost because the message it quotes burned: that message, and the digest
/// of the excerpt. It stays while a copy that was signed with the excerpt may still be sequenced.
const LOST_QUOTE: &str = "outbox-lost-quote";
/// The sequencer that holds the files a waiting message uploaded.
const UPLOADED_TO: &str = "outbox-uploaded-to";

/// The files the queued message `id` waited with are at the space's server now.
pub(crate) fn uploaded(ctx: &Ctx<'_>, space: SpaceId, id: OutboxId) -> Result<()> {
    if ctx.tx.exists(UPLOADED_TO, &id.0)? {
        return Ok(());
    }
    let server = crate::sequencer::key(ctx, space)?;
    ctx.tx.put(UPLOADED_TO, &id.0, &server)
}

/// What `entry` quoted, if `header`, which was sequenced, was signed for its body with the excerpt that
/// `body` does not have any more (§6.7). One that was signed again since says what `body` says.
pub(crate) fn lost_quote(
    tx: &Tx<'_>,
    entry: &OutboxEntry,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<Option<(MessageRef, [u8; 32])>> {
    let Some(lost) = tx.get(LOST_QUOTE, &entry.id.0)? else {
        return Ok(None);
    };
    let header = &header.statement;
    let opens = rtk_crypto::verify_opening(
        &header.content_commitment,
        &body.franking_key,
        &header.commitment_input()?,
        &body.encode()?,
    );
    Ok(opens.is_err().then_some(lost))
}

/// Erase an excerpt from a pending body, retaining its non-quoted content. Prepared headers
/// stay immutable; their encrypted epoch is retired by the same burn's forced update.
pub(crate) fn redact_quote(tx: &Tx<'_>, id: OutboxId, target: MessageRef) -> Result<()> {
    let Some(entry) = load(tx, id)? else {
        return Ok(());
    };
    let Some(bytes) = body(tx, &entry)? else {
        return Ok(());
    };
    let mut body = crate::store::stored_body(&bytes)?;
    if body.reply_to == Some(target)
        && let Some(quote) = body.quote.take()
    {
        let key = entry_key(entry.space, entry.order);
        if entry.waits() || tx.exists(UNANSWERED, &key)? {
            tx.put(LOST_QUOTE, &id.0, &(target, quote.excerpt_digest))?;
        }
        if matches!(entry.state, EntryState::Prepared { .. }) {
            // Its immutable signed commitment opened the original body. If the broker later
            // refuses this ciphertext's epoch, it cannot be resealed after the excerpt is gone.
            tx.put(kind::OUTBOX_REDACTED, &id.0, &target)?;
        }
        let (_, mut redacted) = body.to_plaintext(&[])?;
        if redacted.len() > bytes.len() {
            return Err(SdkError::Invalid("redaction grew the body"));
        }
        redacted.resize(bytes.len(), 0);
        tx.put_with_secret(
            kind::OUTBOX,
            &entry_key(entry.space, entry.order),
            &entry,
            Some(&redacted),
        )?;
    }
    Ok(())
}

/// Whether an outbox entry still holds its body.
pub(crate) fn holds_body(tx: &Tx<'_>, key: rtk_proto::IdempotencyKey) -> Result<bool> {
    Ok(match load(tx, OutboxId(key.0))? {
        Some(entry) => body(tx, &entry)?.is_some(),
        None => false,
    })
}

/// The open (queued or prepared) outbox entries of `space` in FIFO order, read through their
/// index: the unsent backlog, never the accepted history.
pub(crate) fn entries(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<OutboxEntry>> {
    let open: Vec<(Vec<u8>, ())> = tx.scan(kind::OUTBOX_OPEN, space.as_bytes())?;
    let mut entries = Vec::with_capacity(open.len());
    for (key, ()) in open {
        if let Some(entry) = tx.get::<OutboxEntry>(kind::OUTBOX, &key)? {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// This device is about to be a member of `space` again after it left or was removed: what it had
/// queued was for the members of that time, and fails instead of reaching those of now.
pub(crate) fn abandon(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    end_membership(ctx, space, false)
}

/// The removal applied in order, so earlier own deliveries have already
/// settled. Keep unresolved signed sends for evidence until readmission.
pub(crate) fn removed(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    end_membership(ctx, space, true)
}

fn end_membership(ctx: &mut Ctx<'_>, space: SpaceId, preserve: bool) -> Result<()> {
    for mut entry in entries(ctx.tx, space)? {
        if preserve && !crate::transmission::can_recall(ctx, &entry)? {
            continue;
        }
        if matches!(
            entry.state,
            EntryState::Queued | EntryState::Prepared { .. }
        ) {
            if let Some(bytes) = body(ctx.tx, &entry)? {
                let body = crate::store::stored_body(&bytes)?;
                crate::derivation::given_up(ctx, space, entry.id, &body.payload)?;
            }
            entry.state = EntryState::Failed(Outcome::NotAdmitted);
            store(ctx.tx, &entry)?;
            forget_body(ctx.tx, rtk_proto::IdempotencyKey(entry.id.0))?;
        }
    }
    Ok(())
}

/// The first open outbox entry of `space` that may leave it. Unsealed content a stale
/// verification holds (§7.7) is passed over.
pub(crate) fn first_open(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<OutboxEntry>> {
    let tx = ctx.tx;
    let record = space::load(tx, space)?;
    if record.pending_commit.is_some() {
        // Membership maintenance may pass drafts held by a growth confirmation. Prepared
        // entries still go in chain order; unsealed drafts join only the resulting epoch.
        let mut after = None;
        loop {
            let page =
                tx.scan_after::<()>(kind::OUTBOX_OPEN, space.as_bytes(), after.as_deref(), 64)?;
            if page.is_empty() {
                break;
            }
            for (key, ()) in page {
                if let Some(entry) = tx.get::<OutboxEntry>(kind::OUTBOX, &key)?
                    && matches!(entry.state, EntryState::Prepared { .. })
                {
                    return Ok(Some(entry));
                }
                after = Some(key);
            }
        }
    }
    let holding = crate::verification::hold(ctx, &record)?.is_some();
    let mut after = None;
    loop {
        let limit = if holding || !record.policy.policy.checkpoint_before.is_empty() {
            64
        } else {
            1
        };
        let page =
            tx.scan_after::<()>(kind::OUTBOX_OPEN, space.as_bytes(), after.as_deref(), limit)?;
        if page.is_empty() {
            return Ok(None);
        }
        for (key, ()) in page {
            let entry = tx.get::<OutboxEntry>(kind::OUTBOX, &key)?;
            match &entry {
                Some(open)
                    if matches!(open.state, EntryState::Queued)
                        && ((holding && content(tx, open)?) || named_hold(ctx, &record, open)?) =>
                {
                    note!(
                        Debug,
                        Step::Outbox,
                        "waiting for verification before sealing",
                        space = space
                    );
                    after = Some(key)
                }
                _ => return Ok(entry),
            }
        }
    }
}

/// Whether `entry` is content nothing of which was sealed yet.
fn unsealed_content(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    Ok(matches!(entry.state, EntryState::Queued) && content(tx, entry)?)
}

/// Whether `entry` is content no transport was given yet. Once one was, the space was verified when
/// it left, and what follows is that send repeated.
fn unsent_content(ctx: &Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    Ok(crate::transmission::can_recall(ctx, entry)? && content(ctx.tx, entry)?)
}

fn content(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    if !matches!(entry.kind, EntryKind::Message) {
        return Ok(false);
    }
    match body(tx, entry)? {
        Some(bytes) => carries_content(&crate::store::stored_body(&bytes)?.payload),
        None => Ok(true),
    }
}

/// §9.1. Match content by its wire kind, or a request by its exact operation.
/// Maintenance (including the comparison itself) must still pass.
fn named(tx: &Tx<'_>, record: &SpaceRecord, entry: &OutboxEntry) -> Result<bool> {
    let names = &record.policy.policy.checkpoint_before;
    if names.is_empty() || !matches!(entry.kind, EntryKind::Message) {
        return Ok(false);
    }
    let Some(bytes) = body(tx, entry)? else {
        return Ok(false);
    };
    let payload = crate::store::stored_body(&bytes)?.payload;
    Ok(carries_content(&payload)?
        && (names.contains(payload.kind().as_str())
            || matches!(payload, Payload::Request(request) if names.contains(&request.op))))
}

fn named_hold(ctx: &Ctx<'_>, record: &SpaceRecord, entry: &OutboxEntry) -> Result<bool> {
    Ok(named(ctx.tx, record, entry)?
        && crate::verification::waiting_for_peer(ctx, record, entry.id)?)
}

/// Sealing is not sending: content sealed while `space` was verified, and given to no transport
/// since, waits as unsealed content does once the verification ran out (§7.7). It leaves the chain,
/// so that what verifies the space again can go before it.
fn hold_unsent(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    drop_sealed_excerpt(ctx, space)?;
    pass_hidden(ctx, space)?;
    ends_first(ctx, space)?;
    let record = space::load(ctx.tx, space)?;
    let holding = crate::verification::hold(ctx, &record)?.is_some();
    if !holding && record.policy.policy.checkpoint_before.is_empty() {
        return Ok(());
    }
    let mut first = true;
    for entry in entries(ctx.tx, space)? {
        let mut guarded = false;
        if named(ctx.tx, &record, &entry)? && crate::transmission::can_recall(ctx, &entry)? {
            guarded = crate::verification::waiting_for_peer(ctx, &record, entry.id)?;
            if first && guarded {
                crate::verification::start_exchange(ctx, &record, entry.id)?;
            }
            first = false;
        }
        if matches!(entry.state, EntryState::Prepared { .. })
            && (guarded || (holding && unsent_content(ctx, &entry)?))
        {
            // This queues every later one again.
            return queue_again(ctx, entry);
        }
    }
    Ok(())
}

/// A reply that was sealed with an excerpt of a message that burned since, and given to nobody, is
/// sealed again without it (§6.7).
fn drop_sealed_excerpt(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut first: Option<OutboxEntry> = None;
    for (key, _) in ctx.tx.scan::<MessageRef>(kind::OUTBOX_REDACTED, &[])? {
        let id = OutboxId(crate::store::exact(&key, "redacted send")?);
        if let Some(entry) = load(ctx.tx, id)?
            && entry.space == space
            && matches!(entry.state, EntryState::Prepared { .. })
            && first.as_ref().is_none_or(|first| entry.order < first.order)
            && crate::transmission::can_recall(ctx, &entry)?
        {
            first = Some(entry);
        }
    }
    match first {
        // This queues every later one again.
        Some(entry) => queue_again(ctx, entry),
        None => Ok(()),
    }
}

/// What is made of a message waits while a burn of it is ahead of the log, for up to a day
/// ([`source_hidden`]). Whatever this device wrote after it and does not depend on it goes ahead,
/// in its order, up to a control that ends its own sending there ([`ends_sending`]). Once one of them
/// was handed on, its place in the chain may be taken, so all wait.
fn pass_hidden(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if !crate::burn_sync::any_waiting(ctx.tx)?
        || crate::transparent::went_public(ctx, space)?
        || space::load(ctx.tx, space)?.pending_commit.is_some()
    {
        return Ok(());
    }
    let mut ahead = Vec::new();
    let mut behind: Vec<OutboxEntry> = Vec::new();
    let mut open = true;
    for entry in entries(ctx.tx, space)? {
        let hidden = source_hidden(ctx, &entry)?;
        if behind.is_empty() && !hidden {
            continue;
        }
        if !matches!(entry.kind, EntryKind::Message)
            || !crate::transmission::can_recall(ctx, &entry)?
        {
            return Ok(());
        }
        let ends = ends_sending(ctx.tx, &entry)?;
        if open && !hidden && !ends && !depends_on(ctx.tx, &entry, &behind)? {
            ahead.push(entry);
        } else {
            // The place of anything else, such as a register write, decides what it does.
            open &= matches!(
                entry.meta.kind,
                Kind::Text | Kind::Notice | Kind::Request | Kind::Result | Kind::Progress
            );
            behind.push(entry);
        }
    }
    put_ahead(ctx, ahead, behind)
}

/// Spaces where the end of a secret was queued and may wait behind something else.
const ENDS: &str = "outbox-ends";

/// The end of a secret was queued in `space`: at the next pass it goes before whatever this device
/// wrote there earlier and gave to nobody yet, as after a time without the broker (§7.11).
pub(crate) fn go_first(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.put(ENDS, space.as_bytes(), &())
}

fn ends_first(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if !ctx.tx.exists(ENDS, space.as_bytes())?
        || crate::transparent::went_public(ctx, space)?
        || space::load(ctx.tx, space)?.pending_commit.is_some()
    {
        return Ok(());
    }
    ctx.tx.delete(ENDS, space.as_bytes())?;
    let mut ahead = Vec::new();
    let mut behind = Vec::new();
    for entry in entries(ctx.tx, space)? {
        // What was handed on may have its place in the chain, and what follows it goes after it.
        if !matches!(entry.kind, EntryKind::Message)
            || !crate::transmission::can_recall(ctx, &entry)?
        {
            ahead.clear();
            behind.clear();
        } else if ends_a_secret(ctx.tx, &entry)? {
            ahead.push(entry);
        } else {
            behind.push(entry);
        }
    }
    let first = behind.iter().map(|entry| entry.order).min();
    if ahead
        .iter()
        .all(|end| first.is_none_or(|first| end.order < first))
    {
        return Ok(());
    }
    put_ahead(ctx, ahead, behind)
}

fn ends_a_secret(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    if entry.meta.kind != Kind::Control {
        return Ok(false);
    }
    let Some(bytes) = body(tx, entry)? else {
        return Ok(false);
    };
    Ok(match crate::store::stored_body(&bytes)?.payload {
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) => {
            name == crate::secret_proof::CONTROL && crate::secret_proof::only_ends(&body)
                || name == crate::secret_word::CONTROL && crate::secret_word::names_an_end(&body)
        }
        _ => false,
    })
}

/// Give `ahead` and then `behind` the places they hold together. All of them wait and were given to
/// nobody.
fn put_ahead(ctx: &mut Ctx<'_>, ahead: Vec<OutboxEntry>, behind: Vec<OutboxEntry>) -> Result<()> {
    if ahead.is_empty() {
        return Ok(());
    }
    let order: Vec<_> = ahead.iter().chain(&behind).map(|entry| entry.id).collect();
    let sealed = ahead
        .into_iter()
        .chain(behind)
        .filter(|entry| matches!(entry.state, EntryState::Prepared { .. }))
        .min_by_key(|entry| entry.order);
    if let Some(entry) = sealed {
        // This queues every later one again.
        queue_again(ctx, entry)?;
    }
    let mut queued = Vec::with_capacity(order.len());
    for id in order {
        let entry = load(ctx.tx, id)?.ok_or_else(|| crate::store::missing("outbox entry"))?;
        // One whose source burned failed as it was taken back.
        if entry.waits() {
            queued.push(entry);
        }
    }
    rearrange(ctx.tx, queued)
}

/// Whether nothing more of this device's is taken in the space once `entry` is: it closes the space or
/// asks to leave it. It goes after everything written before it, and nothing goes before it that was
/// written after.
fn ends_sending(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    if entry.meta.kind != Kind::Control {
        return Ok(false);
    }
    let Some(bytes) = body(tx, entry)? else {
        return Ok(false);
    };
    Ok(matches!(
        crate::store::stored_body(&bytes)?.payload,
        Payload::Control(rtk_proto::ControlPayload::Domain { name, .. })
            if name == crate::space_close::CONTROL
                || name == crate::space_management::LEAVE_CONTROL
    ))
}

/// Whether `entry` has to stay behind one of `earlier`: it is about the same request, is another
/// version of the same message, or names it as what has to be sequenced first.
fn depends_on(tx: &Tx<'_>, entry: &OutboxEntry, earlier: &[OutboxEntry]) -> Result<bool> {
    let requests = |meta: &SendMeta| [Some(meta.request_id), meta.parent_request];
    let own = requests(&entry.meta);
    let replaced = replaces(tx, entry)?;
    let first = [
        tx.get::<OutboxId>(crate::approval::REQUIRED_PROOF, &entry.id.0)?,
        tx.get::<OutboxId>("fork-disclosure-carrier", &entry.id.0)?,
    ];
    for other in earlier {
        if first.contains(&Some(other.id))
            || requests(&other.meta)
                .iter()
                .any(|request| request.is_some() && own.contains(request))
            || (replaced.is_some() && replaced == replaces(tx, other)?)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The message that `entry` is a new version of.
fn replaces(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<Option<MessageRef>> {
    let Some(bytes) = body(tx, entry)? else {
        return Ok(None);
    };
    Ok(match crate::store::stored_body(&bytes)?.payload {
        Payload::Text(text) => text.supersedes,
        Payload::Notice(notice) => notice.supersedes,
        _ => None,
    })
}

/// The broker refused the message `entry` because the space's policy changed since it was signed,
/// and looked before that whether it has it. It is signed anew under the policy of now. `false` where
/// this device knows of no newer one.
pub(crate) fn signed_before_change(ctx: &mut Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    let (EntryKind::Message, EntryState::Prepared { header, .. }) = (&entry.kind, &entry.state)
    else {
        return Ok(false);
    };
    let record = space::load(ctx.tx, entry.space)?;
    if header.statement.policy_generation >= space::header_generation(ctx.tx, &record)? {
        return Ok(false);
    }
    crate::transmission::clear(ctx.tx, entry.id)?;
    queue_again(ctx, entry.clone())?;
    Ok(true)
}

/// How often a message goes again while this device knows of no newer policy than it was signed
/// under.
const STALE_POLICY_TRIES: u32 = 8;

/// The refusal of the message `entry` can overtake the broker's notice of the change that caused it.
/// It waits for that notice through a few tries before the refusal is final.
pub(crate) fn may_hear_of_change(ctx: &Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    Ok(matches!(entry.kind, EntryKind::Message)
        && matches!(entry.state, EntryState::Prepared { .. })
        && crate::transmission::refusals(ctx.tx, entry.id)? < STALE_POLICY_TRIES)
}

/// Take a sealed `entry` the broker does not have out of the chain, and every later one with it.
fn queue_again(ctx: &mut Ctx<'_>, mut entry: OutboxEntry) -> Result<()> {
    unseal_suffix(ctx, &mut entry)?;
    store(ctx.tx, &entry)
}

fn unseal_suffix(ctx: &mut Ctx<'_>, entry: &mut OutboxEntry) -> Result<()> {
    unlink_refused(ctx, entry)?;
    unseal(ctx, entry)
}

/// `entry` gives up its signature. If no copy of it could be taken any more, it is again one that
/// nobody else has, and can be withdrawn.
fn unseal(ctx: &Ctx<'_>, entry: &mut OutboxEntry) -> Result<()> {
    if crate::transmission::may_have_left(ctx, entry.id)?
        && crate::transmission::can_recall(ctx, entry)?
    {
        crate::transmission::settled(ctx.tx, entry.id)?;
    }
    // It is signed for what its body says now.
    ctx.tx.delete(kind::OUTBOX_REDACTED, &entry.id.0)?;
    entry.state = EntryState::Queued;
    Ok(())
}

/// `header` was sequenced although this device had given its place in the chain away: a copy that
/// left in a bundle arrived after the entry was burned or signed again. What the sequencer took
/// stands (§8.6), so whatever was signed for that place is sealed again behind it.
pub(crate) fn restore_sequenced(
    ctx: &mut Ctx<'_>,
    entry: OutboxEntry,
    header: &SignedHeader,
    mls: Vec<u8>,
) -> Result<OutboxEntry> {
    let burned = matches!(entry.state, EntryState::Failed(Outcome::TargetBurned));
    let key = entry_key(entry.space, entry.order);
    if !matches!(entry.kind, EntryKind::Message)
        || !(burned || entry.waits() || ctx.tx.exists(UNANSWERED, &key)?)
        || matches!(&entry.state, EntryState::Prepared { header: own, .. } if own == header)
    {
        return Ok(entry);
    }
    let rival = entries(ctx.tx, entry.space)?.into_iter().find(|other| {
        matches!(&other.state, EntryState::Prepared { header: own, .. }
            if own.statement.prev_link == header.statement.prev_link)
    });
    match rival {
        Some(rival) if matches!(rival.kind, EntryKind::Commit(_)) => {
            fail_refused(ctx, rival, Outcome::EpochStale)?;
        }
        Some(rival) => queue_again(ctx, rival)?,
        None => {}
    }
    if burned {
        ctx.tx.put("derived-burn-pending", &entry.id.0, &())?;
    }
    let restored = OutboxEntry {
        state: EntryState::Prepared {
            header: header.clone(),
            mls,
            generation: ctx.next_generation()?,
        },
        ..entry
    };
    ctx.tx.delete(UNANSWERED, &key)?;
    store(ctx.tx, &restored)?;
    Ok(restored)
}

/// Whether `payload` says something to the members, as opposed to maintaining the space: who is
/// in it, what they may do, what they have to stop, the keys and facts that takes, and what they
/// compare. A space whose verification is stale holds the first and lets the second pass (§7.7),
/// so that the members can verify it again, and an administrator can change what it requires.
pub(crate) fn carries_content(payload: &Payload) -> Result<bool> {
    use rtk_proto::ControlPayload;
    let Payload::Control(control) = payload else {
        return Ok(!matches!(payload, Payload::Checkpoint(_)));
    };
    Ok(match control {
        ControlPayload::Cancel { .. }
        | ControlPayload::Andon { .. }
        | ControlPayload::Attempt(_) => false,
        ControlPayload::OutcomeDetails { .. } => true,
        ControlPayload::Domain { name, body } if name == crate::consent::BOUNDARY_CONTROL => {
            !body.is_empty()
        }
        #[cfg(feature = "calls")]
        ControlPayload::Domain { name, body } if name == crate::calls::CONTROL => {
            !crate::calls::without_content(name, body)
        }
        ControlPayload::Domain { name, .. } => {
            !(crate::state_control::of(payload).is_some()
                || [
                    crate::verification::CONTROL,
                    crate::departure::CONTROL,
                    space::ADMISSION_CONTROL,
                    crate::device_rotation::DEVICE_ROTATION_CONTROL,
                    crate::identity_link::DEVICE_SET_CONTROL,
                    crate::identity_journal::IDENTITY_CONTROL,
                    crate::trust::ORG_ROOT_CONTROL,
                    crate::withdrawal::CONTROL,
                    crate::approval::REVOKE_CONTROL,
                    crate::safety::CONTROL,
                    crate::secret_word::CONTROL,
                    crate::blocks::CONTROL,
                    crate::blocks::CHANGES_CONTROL,
                    crate::openings::CONTROL,
                    crate::admission_key::RECEIVER_CONTROL,
                    crate::admission_key::KEY_CONTROL,
                    crate::admission_key::REQUESTS_CONTROL,
                    crate::ops::LOCATOR_KEY_CONTROL,
                    crate::ops::EARLIER_LOCATOR_KEYS_CONTROL,
                    crate::space_close::CONTROL,
                    crate::missed::QUESTION_CONTROL,
                    crate::missed::COPY_CONTROL,
                ]
                .contains(&name.as_str()))
        }
    })
}

// Recheck at release too. A withdrawal can arrive while a message is queued.
pub(crate) fn check_mechanisms(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    thread: ThreadId,
    payload: &Payload,
    refs: &[Locator],
) -> Result<()> {
    if let Payload::Notice(notice) = payload
        && notice.safety
        && !crate::ops::may_post(&record.policy, ctx.principal()?, notice, ctx.now)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if matches!(payload, Payload::Control(rtk_proto::ControlPayload::Domain {name, ..}) if name == crate::SUMMARY_CONTROL)
        && !crate::summary::declared(ctx, &record.policy, ctx.principal()?, ctx.now)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    record.check_thread(thread, payload)?;
    if let Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) = payload
        && name == crate::reputation::SHARED_CONTROL
    {
        crate::reputation::check_share(ctx, record, body)?;
    }
    let tx = ctx.tx;
    if !record.group.required.is_empty() && carries_content(payload)? {
        crate::withdrawal::require_usable(tx, &record.group.required)?;
    }
    if let Payload::Secret(secret) = payload
        && let Some(authority) = &secret.authority
        && (authority.statement.creator != ctx.principal()?
            || authority.statement.space != record.space)
    {
        crate::withdrawal::require_named(tx, "secret.s1")?;
    }
    if let Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) = payload
        && (name == crate::consent::PUBLISHED_CONTROL
            || name == crate::availability::CONTROL
            || crate::derivation::grants_consent(name, body)?
            || crate::secret_consent::grants_consent(ctx, name, body)?)
    {
        crate::withdrawal::require_named(tx, "consent.manifest")?;
    }
    if matches!(payload, Payload::State(_)) {
        crate::withdrawal::require_named(tx, "register")?;
    }
    let locator_control = match payload {
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) => {
            name == crate::ops::LOCATOR_KEY_CONTROL
                || name == crate::ops::EARLIER_LOCATOR_KEYS_CONTROL
                || crate::request_lifecycle::control_cites_locator(name, body)
        }
        _ => false,
    };
    if !refs.is_empty() || locator_control {
        crate::withdrawal::require_named(tx, "locator")?;
    }
    Ok(())
}

fn next_order(tx: &Tx<'_>, space: SpaceId) -> Result<u64> {
    Ok(tx
        .last::<OutboxEntry>(kind::OUTBOX, space.as_bytes())?
        .map_or(1, |(_, entry)| entry.order.saturating_add(1)))
}

/// Queue a composed message. The body is sealed into the outbox's secret column; nothing is
/// encrypted to the group until the entry is prepared.
pub(crate) fn queue(ctx: &mut Ctx<'_>, compose: Compose) -> Result<OutboxId> {
    check_wake_targets(ctx, compose.space, &compose.wake_targets)?;
    queue_checked(ctx, compose)
}

/// Only members of the space are woken (§11.2): the sender learns now of one that is not.
pub(crate) fn check_wake_targets(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    targets: &BTreeSet<PrincipalId>,
) -> Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    let members: BTreeSet<_> = space::roster(ctx, space)?
        .iter()
        .map(|member| member.principal)
        .collect();
    if targets.is_subset(&members) {
        Ok(())
    } else {
        Err(Outcome::NotAdmitted.into())
    }
}

/// The messages that a waiting one is made of itself ([`crate::lineage::direct`]), by its ID.
const MADE_OF: &str = "outbox-made-of";

pub(crate) fn made_of(tx: &Tx<'_>, id: OutboxId) -> Result<BTreeSet<MessageRef>> {
    Ok(tx.get(MADE_OF, &id.0)?.unwrap_or_default())
}

/// The class that will be queued after applying the sender's choice and the
/// restrictions inherited from managed quotes and other sources (§8.8).
pub(crate) fn inherited_burn(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    compose: &mut Compose,
) -> Result<(HeaderBurnClass, rtk_proto::MessageLineage)> {
    let mut burn_class = chosen_burn(ctx, record, compose)?;
    if matches!(compose.payload, Payload::Text(_))
        && let Some(request) = &compose.request
        && crate::request_close::waits(&burn_class.triggers)
        && !crate::request_close::known(
            ctx.tx,
            compose.space,
            request.parent.map_or(request.request_id, |p| p.0),
        )?
    {
        return Err(Outcome::DependencyMissing.into());
    }
    let lineage = crate::lineage::compose(ctx, record, compose, &mut burn_class)?;
    burn_class = crate::request_close::applicable(&compose.payload.kind(), burn_class);
    Ok((burn_class, lineage))
}

/// Before lineage can impose additional restrictions, check the sender's choice (§8.2).
fn chosen_burn(ctx: &Ctx<'_>, record: &SpaceRecord, compose: &Compose) -> Result<HeaderBurnClass> {
    // The burn class must fit the space's retention envelope: a trigger that could fire
    // before the floor is refused before anything is sealed (§8.3).
    //
    // A trigger that waits for a request needs one to wait for. Without it the message would stay
    // until the ceiling, against its label, so an explicit choice is refused and a space's
    // default does not apply.
    if compose.request.is_none()
        && compose.burn.as_ref().is_some_and(|burn| {
            burn.triggers.triggers().iter().any(|trigger| {
                // §6.7: the reply is not a request child. Its sealed quote follows
                // the target's authenticated global burn, without revealing reply_to.
                crate::request_close::waits_for_a_request(*trigger)
                    && !(compose.quote.is_some() && compose.inherited.triggers().contains(trigger))
            })
        })
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let default_burn = crate::space_management::default_burn(ctx.tx, record, compose.thread)?;
    let default_burn = if compose.request.is_none() {
        crate::request_close::without_request(default_burn)
    } else {
        default_burn
    };
    let burn_class = match &compose.burn {
        // What maintains the space is not content: a member that reads it late needs it all the
        // same.
        None if crate::state_control::lasts(&compose.payload)
            || !carries_content(&compose.payload)? =>
        {
            HeaderBurnClass::default()
        }
        // A message can be stricter than its space, never looser (§8.2).
        Some(burn) if space::post_right(&compose.payload.kind()) == Some("send") => {
            let mut tightened = rtk_retention::policy::tighten(&default_burn, burn);
            tightened.hide_until_floor = burn.hide_until_floor;
            tightened
        }
        Some(burn) => burn.clone(),
        None => default_burn,
    };
    // The space says which triggers its members may choose. What a message inherits from its
    // sources, the time their own ceiling leaves among it, is no choice, and is checked where the
    // sources were sent.
    let chosen = burn_class.triggers.triggers().iter();
    let chosen = chosen.filter(|trigger| !compose.inherited.triggers().contains(trigger));
    let chosen = HeaderBurnClass {
        triggers: rtk_types::BurnClass::new(chosen.copied()),
        hide_until_floor: burn_class.hide_until_floor,
    };
    crate::space_management::check_send(record, &chosen)?;
    Ok(burn_class)
}

pub(crate) fn send_envelope(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    thread: ThreadId,
    retention: Option<rtk_types::RetentionClass>,
) -> Result<rtk_retention::policy::Envelope> {
    let mut envelope = crate::space_management::thread_envelope(tx, record, thread)?;
    if let Some(retention) = retention {
        envelope.retention =
            rtk_retention::policy::tighten_retention(envelope.retention, retention)?;
    }
    Ok(envelope)
}

/// As [`queue`], for wake targets that were checked when they were named. The sequencer's answer
/// names one that has left since.
pub(crate) fn queue_checked(ctx: &mut Ctx<'_>, mut compose: Compose) -> Result<OutboxId> {
    if (compose.wake != WakeLevel::None && compose.payload.kind().never_wakes())
        || (matches!(compose.payload, Payload::Reaction(_)) && compose.state_change.is_some())
    {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Delivery,
            "inbox-only message requested a wake or reaction claimed a state change",
            space = compose.space,
            outcome = Outcome::HeaderMismatch
        );
        return Err(Outcome::HeaderMismatch.into());
    }
    if compose.attachments.len() > rtk_proto::MAX_ATTACHMENTS {
        return Err(Outcome::Malformed.into());
    }
    if let Payload::Request(request) = &mut compose.payload {
        request.feedback_key = Some(crate::request::feedback_key(ctx)?);
    }
    if let Payload::Secret(secret) = &compose.payload {
        // What this device seals to itself is no gift: a bridge's own platform credential.
        let given = secret.envelopes.iter();
        for envelope in given.filter(|envelope| envelope.device != ctx.inner.device) {
            for recipient in crate::space::holders(ctx, compose.space, envelope.device)? {
                crate::secret_consent::require_recipient(ctx, recipient)?;
                crate::probation::require_no_stranger(ctx, recipient)?;
            }
        }
    }
    if crate::state_control::journaled(&compose.payload) {
        compose.state_change = Some((StateChange::AuthorityChange, Generation(0)));
    } else if crate::state_control::withdraws_approval(&compose.payload) {
        compose.state_change = Some((StateChange::RevokeApproval, Generation(0)));
    } else if matches!(compose.state_change, Some((StateChange::RevokeApproval, _))) {
        return Err(Outcome::HeaderMismatch.into());
    }
    crate::ops::prepare_quote(ctx, &mut compose)?;
    if let Some(id) = crate::delegate::before(ctx, &compose)? {
        return Ok(id);
    }
    if let (Some((StateChange::Decline, generation)), Some(request)) =
        (compose.state_change, &compose.request)
    {
        crate::effect::give_back(ctx, compose.space, request.request_id, generation)?;
    }
    let reply_depth = crate::ops::prepare_reply(ctx, &compose)?;
    crate::mention::prepare(ctx, &mut compose)?;
    let record = space::load(ctx.tx, compose.space)?;
    space::require_sendable(&record)?;
    crate::custody_evidence::tell(ctx, &record, None, &mut compose.payload)?;
    check_mechanisms(
        ctx,
        &record,
        compose.thread,
        &compose.payload,
        &compose.refs,
    )?;
    if let Payload::Report(bytes) = &compose.payload {
        crate::reporting::check_packets(ctx, compose.space, bytes, true)?;
    }
    // The space's policy decides who posts what (`announce`: publishers send, members react).
    if !record.policy.posts(
        ctx.principal()?,
        &compose.payload.kind(),
        compose.thread,
        ctx.now,
    ) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    if record.policy.is_guest(ctx.principal()?) {
        crate::join_link::guest_says(&compose.payload)?;
    }
    if compose.payload.kind() != rtk_types::Kind::Control {
        crate::gateway_inventory::before_sending(ctx, compose.space)?;
    }
    let (mut burn_class, lineage) = inherited_burn(ctx, &record, &mut compose)?;
    let made_of = crate::lineage::direct(ctx.tx, &compose)?;
    let mut envelope = if crate::state_control::lasts(&compose.payload) {
        let envelope = record.policy.envelope()?;
        // Everybody would take it for void ([`crate::state_control::names_its_end`]).
        let asked = compose.retention.take().and_then(|asked| asked.ceiling());
        if burn_class != HeaderBurnClass::default() || asked.is_some() {
            return Err(Outcome::PolicyDenied.into());
        }
        envelope
    } else {
        send_envelope(ctx.tx, &record, compose.thread, compose.retention)?
    };
    if matches!(compose.payload, Payload::Progress(_)) {
        // Claim, renewal and decline are progress too. Only add the §6.9 default
        // and its finite ceiling together when policy permits both. Never opt
        // the sender into hiding, or discard an explicit or inherited trigger.
        let mut candidate = envelope.clone();
        if candidate.retention.ceiling().is_none()
            && let Some(retention) = rtk_types::RetentionClass::new(
                candidate.retention.floor(),
                Some(ctx.operational()?.burn_ceiling),
            )
        {
            candidate.retention = retention;
        }
        if compose.burn.is_none() && compose.request.is_some() {
            let automatic = HeaderBurnClass {
                triggers: rtk_delivery::progress_burn(),
                hide_until_floor: burn_class.hide_until_floor,
            };
            if crate::space_management::check_send(&record, &automatic).is_ok()
                && rtk_retention::policy::check_send(&candidate, &automatic, ctx.now).is_ok()
            {
                burn_class = rtk_retention::policy::tighten(&burn_class, &automatic);
            }
        }
        if envelope.retention.ceiling().is_none()
            && crate::request_close::waits(&burn_class.triggers)
        {
            envelope = candidate;
            compose.retention = Some(envelope.retention);
        }
    }
    rtk_retention::policy::check_send(&envelope, &burn_class, ctx.now)?;
    if let Payload::Request(request) = &compose.payload
        && request.independently_reproducible_evidence
    {
        let end = compose
            .attachments
            .iter()
            .filter_map(|a| a.attachment.deadline(ctx.now))
            .min();
        rtk_retention::policy::AcceptanceContract::evidence(
            request.deadline,
            ctx.operational()?.closing_windows(),
        )
        .check_evidence(&envelope, &burn_class, ctx.now, end)?;
    }
    // Protocol replies may be queued while a confirmation is pending; their content is
    // still held by the same preparation/transmission gate as an ordinary message.
    if compose.payload.kind() != Kind::Control {
        pre_send(ctx, compose.space, compose.thread)?;
        tell_agent(ctx, compose.space, &compose.payload.kind())?;
    }
    if compose.wake == WakeLevel::None && !compose.wake_targets.is_empty() {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    if compose.wake != WakeLevel::None {
        // This device's own wakes are edges of any wake cycle it is part of (§11.5).
        let me = ctx.principal()?;
        let mut cycles = crate::dispatch::device_cycles(ctx, compose.space, me)?;
        for target in &compose.wake_targets {
            let _ = crate::dispatch::observe_wake(&mut cycles, ctx, compose.space, me, *target);
        }
        ctx.tx
            .put(crate::dispatch::CYCLES, compose.space.as_bytes(), &cycles)?;
    }
    let id = OutboxId(ctx.random());
    if compose.retention.is_some() {
        ctx.tx.put("outbox-retention", &id.0, &envelope.retention)?;
    }
    if !made_of.is_empty() {
        ctx.tx.put(MADE_OF, &id.0, &made_of)?;
        for source in &made_of {
            crate::derivation::track_text(ctx, id, *source)?;
        }
    }
    let delegated_capability = crate::delegate::record(ctx, &compose, id)?;
    if matches!(compose.payload, Payload::Request(_)) {
        let capability = delegated_capability
            .as_ref()
            .or_else(|| {
                compose
                    .request
                    .as_ref()
                    .and_then(|request| request.capability.as_ref())
            })
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
        let (_, token) = crate::capability::request_token(capability, ctx.inner.device)?;
        let issuer = crate::capability::issuer(ctx, &record, &token)?;
        rtk_policy::capability_constraints(&token, issuer.root)?;
    }
    let franking = FrankingKey::generate(&mut *ctx.rng);
    let mut request = compose.request;
    let effect_key = request.as_mut().and_then(|r| r.effect_key.take());
    let kind = compose.payload.kind();
    let default_class = default_op_class(&compose.payload);
    if crate::state_control::role_change(&compose.payload) {
        compose.state_change = Some((StateChange::RoleChange, Generation(0)));
    } else if matches!(compose.state_change, Some((StateChange::RoleChange, _))) {
        return Err(Outcome::HeaderMismatch.into());
    }
    let mut body = SealedBody::new(compose.payload, franking);
    body.lineage = lineage;
    body.lineage.parent_constraints = compose.parent_constraints;
    if crate::transparent::travels(&record, &kind)? {
        if !body.lineage.parent_constraints.is_empty() {
            return Err(Outcome::PolicyDenied.into());
        }
        // What everyone can read names no other space.
        body.lineage
            .derived_from
            .retain(|source| source.space == compose.space);
    }
    if !compose.attachments.is_empty() {
        body.file_opening = Some(rtk_crypto::FileOpening::generate(&mut *ctx.rng));
    }
    // A file of this space that is only shared again moves with it. Any other lies as an upload
    // where this device sent it, and an upload stays behind when the space moves (§18.4).
    let uploads = compose.attachments.iter().any(|file| {
        file.unsent.is_none()
            && file
                .source
                .is_none_or(|source| source.space != compose.space)
    });
    let mut unsent = Vec::new();
    for prepared in compose.attachments {
        if prepared.space != compose.space {
            return Err(Outcome::HeaderMismatch.into());
        }
        if let Some(at) = prepared.attachment.deadline(ctx.now) {
            if crate::transparent::travels(&record, &kind)? {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::attachment::check_deadline(
                &record,
                envelope.retention,
                at,
                ctx.now,
                burn_class.hide_until_floor,
            )?;
        }
        if let Some(file) = prepared.unsent {
            unsent.push((prepared.attachment.sealed.ciphertext_hash, file));
        }
        body.attachments.push(prepared.attachment);
    }
    body.file_commitment()?;
    body.reply_to = compose.reply_to;
    body.quote = compose.quote;
    body.reply_depth = reply_depth;
    body.mentions = compose.mentions;
    if body
        .mentions
        .iter()
        .any(|m| matches!(m.target, rtk_proto::MentionTarget::Principal(_)))
    {
        body.mention_feedback = Some(crate::request::feedback_key(ctx)?);
    }
    body.refs = compose.refs;
    body.derivative_policy = compose.derivative_policy;
    // Include messages generated by the endpoint. State controls require
    // the default policy and a re-share preserves the original commitment.
    if crate::state_control::of(&body.payload).is_none()
        && !matches!(&body.payload,Payload::External(value) if value.source==rtk_delivery::RESHARE_SOURCE)
    {
        body.bridge_only =
            crate::derivation::narrow_to_decision(ctx, compose.space, &mut body.derivative_policy)?;
    }
    body.effect_key = effect_key;
    crate::derivation::track_summary_draft(ctx, id, &body)?;
    crate::burn::track_pending(ctx.tx, id, &mut body)?;
    crate::effect::replay::track_draft(ctx, id, &body.payload)?;
    let (_, plaintext) = body.to_plaintext(&[])?;
    let (
        request_id,
        parent_request,
        ancestry_digest,
        hop_count,
        op_class,
        effect_class,
        capability,
    ) = match request {
        Some(request) => {
            let (parent, ancestry, hops) = match request.parent {
                None => (
                    None,
                    AncestryDigest::root(&compose.space, &request.request_id),
                    0,
                ),
                Some((parent, digest, hops)) => (
                    Some(parent),
                    AncestryDigest::child(&digest, &request.request_id),
                    hops.checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
                ),
            };
            (
                request.request_id,
                parent,
                ancestry,
                hops,
                request.op_class,
                request.effect_class,
                request.capability,
            )
        }
        None => {
            let request_id =
                if let Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
                    &body.payload
                    && name == crate::governance::NARROWING_CONTROL
                {
                    crate::governance::narrowing_id(compose.space, id.0, body)?
                } else if body.quote.is_some() && crate::request_close::waits(&burn_class.triggers)
                {
                    crate::request_close::independent_id(&body)?
                } else {
                    RequestId::from_bytes(ctx.random())
                };
            (
                request_id,
                None,
                AncestryDigest::root(&compose.space, &request_id),
                0,
                default_class,
                None,
                None,
            )
        }
    };
    let subject = parent_request.unwrap_or(request_id);
    if let Payload::Progress(report) = &body.payload
        && (report.request != subject
            || compose
                .state_change
                .is_some_and(|(change, _)| !change.is_progress()))
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let (claimed_state_change, claim_generation) = match compose.state_change {
        None if kind == Kind::Progress => {
            let held = crate::request::require(ctx.tx, compose.space, subject)?;
            let generation = held
                .owned_generation(ctx)?
                .ok_or(SdkError::Outcome(Outcome::Fenced))?;
            (None, generation)
        }
        Some((StateChange::FollowBurn { grant }, generation)) => {
            let grant = rtk_proto::ProjectionEnd::for_copy(
                grant,
                compose.space,
                ctx.inner.device,
                request_id,
                id.key(),
            )?;
            (Some(StateChange::FollowBurn { grant }), generation)
        }
        Some((change, generation)) => (Some(change), generation),
        // Everybody counts the windows this deployment chose, so the request says so (§6.5).
        None if kind == Kind::Request => {
            let windows = ctx.operational()?.closing_windows();
            (
                (windows != rtk_types::ClosingWindows::default())
                    .then_some(StateChange::Submit(windows)),
                Generation(0),
            )
        }
        None => (None, Generation(0)),
    };
    let meta = SendMeta {
        thread: compose.thread,
        kind,
        op_class,
        request_id,
        parent_request,
        ancestry_digest,
        hop_count,
        claimed_state_change,
        claim_generation,
        audience: compose.audience,
        wake_requested: compose.wake,
        wake_targets: compose.wake_targets,
        budget_claim: compose.budget_claim,
        burn_class,
        effect_class,
        capability_ref: delegated_capability.or(capability),
    };
    rtk_env::log::link(Some(request_id), None, None);
    crate::budget::admit_claim(ctx, &record, &meta)?;
    if uploads {
        let server = crate::sequencer::key(ctx, compose.space)?;
        ctx.tx.put(UPLOADED_TO, &id.0, &server)?;
    }
    for (hash, file) in &unsent {
        crate::attachment::keep_unsent(ctx.tx, compose.space, id, hash, file)?;
    }
    let entry = OutboxEntry {
        id,
        space: compose.space,
        order: next_order(ctx.tx, compose.space)?,
        created_at: ctx.now,
        meta,
        kind: EntryKind::Message,
        state: EntryState::Queued,
    };
    store(ctx.tx, &entry)?;
    ctx.tx.put_with_secret(
        kind::OUTBOX,
        &entry_key(entry.space, entry.order),
        &entry,
        Some(&plaintext),
    )?;
    rtk_env::failpoint!("outbox.after_enqueue")?;
    Ok(id)
}

/// Where the pre-send rule (§4.3 rules 49–50) leaves a space's sends now.
pub(crate) enum SendGate {
    /// Nothing grew unacknowledged, or the growth was shown or validated.
    Open,
    /// Paused under `expansion: hold` until a human confirms the growth in a ceremony.
    Paused(rtk_types::ProposalId),
    /// A human has yet to see a notification or an agent awaits a policy change.
    Waiting(Option<String>),
    /// The agent's policy refuses the growth: its sends are refused.
    Refused,
}

/// The pre-send rule (§4.3 rules 49–50), decided at every send and again just before any
/// queued content is sealed for the current membership: when membership grew since this device
/// last acknowledged it, a human's endpoint shows exactly what changed and, under
/// `expansion: hold`, pauses outbound sends until the human confirms it in a ceremony; an
/// agent's endpoint applies its policy, which validates (acknowledging it) or refuses.
///
/// Becoming public is the same to a transparent space (§6.2), whatever its policy says of
/// expansion: a human confirms it before they send again.
pub(crate) fn send_gate(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    thread: Option<ThreadId>,
) -> Result<SendGate> {
    let mut record = space::load(ctx.tx, space)?;
    let grew = record.membership_generation > record.acknowledged_generation;
    let human = ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human;
    if !crate::egress::posture_allows(ctx, &record, thread)? {
        note!(Debug, Step::Outbox, "space posture prevents sending", space);
        return Ok(SendGate::Waiting(None));
    }
    if !human {
        // What an agent wrote before its space became public is refused by itself (`entry_gate`),
        // and it is told before it writes there again (`tell_agent`).
        if !grew {
            return Ok(SendGate::Open);
        }
        space::acknowledge(ctx, &mut record)?;
        return Ok(SendGate::Open);
    }
    if let Some(id) = crate::egress::hold(ctx, space)? {
        note!(
            Debug,
            Step::Outbox,
            "destination growth awaits confirmation",
            space
        );
        return Ok(SendGate::Paused(id));
    }
    let membership = if grew || crate::transparent::went_public(ctx, space)? {
        let changes = space::changes(ctx, &record)?;
        if let Some(proposal) = changes.proposal {
            crate::ceremony::keep(ctx.tx, &proposal)?;
            note!(Debug, Step::Outbox, "membership awaits confirmation", space);
            return Ok(SendGate::Paused(proposal.id));
        }
        Some(changes.rendered)
    } else {
        None
    };
    Ok(match crate::egress::notice(ctx, &record, membership)? {
        Some(text) => {
            note!(
                Debug,
                Step::Outbox,
                "audience notice awaits display",
                space,
                grew
            );
            SendGate::Waiting(Some(text))
        }
        None => SendGate::Open,
    })
}

/// Refuse once what an agent writes to a space that is public since it last wrote there, so that
/// it knows. Only what it writes itself: a result or a receipt answers somebody else, and nobody
/// would send it a second time. What it wrote before stays refused.
fn tell_agent(ctx: &mut Ctx<'_>, space: SpaceId, kind: &Kind) -> Result<()> {
    if !matches!(kind, Kind::Text | Kind::Notice | Kind::Request)
        || !crate::transparent::went_public(ctx, space)?
        || ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human
    {
        return Ok(());
    }
    // The refusal rolls the transaction back, so that it was told is kept beside it.
    let first = {
        let told = ctx.inner.told_public.lock();
        let mut told = told.unwrap_or_else(std::sync::PoisonError::into_inner);
        let first = told.insert(space);
        if !first {
            told.remove(&space);
        }
        first
    };
    if first {
        return Err(SdkError::SpaceIsPublic);
    }
    let unpublished = crate::transparent::unpublished(ctx, space)?;
    withdraw_unsent(ctx, unpublished)?;
    crate::transparent::publish_decided(ctx, space)
}

fn pre_send(ctx: &mut Ctx<'_>, space: SpaceId, thread: ThreadId) -> Result<()> {
    match send_gate(ctx, space, Some(thread))? {
        SendGate::Open => Ok(()),
        SendGate::Paused(proposal) => Err(SdkError::CeremonyRequired(proposal)),
        SendGate::Waiting(Some(text)) => Err(SdkError::AudienceChanged(space, text)),
        SendGate::Waiting(None) | SendGate::Refused => {
            Err(SdkError::Outcome(Outcome::PolicyDenied))
        }
    }
}

/// Whether `payload` only stops content from leaving the space, or a secret from being used: the end of
/// a bridge's attachment, an author's withdrawal of a consent, a creator's word on which of its
/// secrets stand, a batch of carried ends, a person's to their own devices on what they accept, or the grants a custodian judges by, which name no content. Nothing holds it up.
fn takes_back(ctx: &Ctx<'_>, entry: &OutboxEntry, payload: &Payload) -> Result<bool> {
    match payload {
        Payload::Control(rtk_proto::ControlPayload::Domain { name, .. })
            if name == crate::bridge_approval::DETACHED_CONTROL
                || name == crate::secret_word::CONTROL
                || name == crate::blocks::CONTROL
                || name == crate::blocks::CHANGES_CONTROL
                || name == crate::openings::CONTROL
                || name == crate::custody_evidence::CONTROL =>
        {
            Ok(true)
        }
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
            if name == crate::secret_proof::CONTROL =>
        {
            Ok(crate::secret_proof::only_ends(body))
        }
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
            if name == crate::derivation::CONSENT_CONTROL =>
        {
            crate::derivation::withdraws(ctx, entry.space, entry.id, body)
        }
        _ => Ok(false),
    }
}

/// Whether `payload` is an authenticated admission protocol fact. A carrier that fails its check
/// is an ordinary message; a check that could not be made (this endpoint's own storage failing)
/// is no such verdict and comes back as the error.
fn admission_carrier(ctx: &mut Ctx<'_>, entry: &OutboxEntry, payload: &Payload) -> Result<bool> {
    let space = entry.space;
    let Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) = payload else {
        return Ok(false);
    };
    Ok(
        if (name == crate::consent::BOUNDARY_CONTROL && body.is_empty())
            || name == crate::space_management::LEAVE_CONTROL
            || takes_back(ctx, entry, payload)?
        {
            true
        } else if name == space::ADMISSION_CONTROL {
            verdict(space::check_admission_data(
                ctx,
                space,
                ctx.inner.device,
                ctx.now,
                body,
            ))?
            .is_ok()
        } else {
            // An anchor, a request for one or a question for copies says nothing a member of the group
            // could not compute, or no more than what this device lacks. Leaving or still serving a call
            // is no content.
            #[cfg(feature = "calls")]
            if crate::calls::without_content(name, body) {
                return Ok(true);
            }
            [
                crate::newcomer::ANCHOR_CONTROL,
                crate::newcomer::REQUEST_CONTROL,
                crate::missed::QUESTION_CONTROL,
                crate::space_close::CONTROL,
            ]
            .contains(&name.as_str())
        },
    )
}

/// Sealed controls carry content too. Only authenticated admission protocol facts and
/// content-free MLS maintenance may precede confirmation of a larger content audience.
fn held_by_pre_send(ctx: &mut Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    if !matches!(entry.kind, EntryKind::Message) {
        return Ok(false);
    }
    let Some(bytes) = body(ctx.tx, entry)? else {
        return Ok(true);
    };
    Ok(!admission_carrier(
        ctx,
        entry,
        &crate::store::stored_body(&bytes)?.payload,
    )?)
}

/// Whether a queued entry may be sealed and sent now. `Refused` is a verdict on the entry (its
/// delegate's authority, its right to post, its derivation's policy, the agent's policy on a
/// membership growth), and fails it for good. A check that could not be made, because this
/// endpoint's own storage or runtime failed, says nothing about the entry: it comes back as the
/// error, the entry stays queued, and it is gated again when the fault is gone.
fn entry_gate(ctx: &mut Ctx<'_>, entry: &OutboxEntry) -> Result<SendGate> {
    let record = space::load(ctx.tx, entry.space)?;
    if let Err(outcome) = verdict(crate::budget::admit_claim(ctx, &record, &entry.meta))? {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Outbox,
            "a queued message claims a budget it may not use",
            space = entry.space,
            outcome
        );
        return Ok(SendGate::Refused);
    }
    if let Err(outcome) = verdict(crate::delegate::recheck_queued(ctx, &record, entry))? {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Outbox,
            "a queued message has no authority of a delegate any more",
            space = entry.space,
            outcome
        );
        return Ok(SendGate::Refused);
    }
    if !record.policy.posts(
        ctx.principal()?,
        &entry.meta.kind,
        entry.meta.thread,
        ctx.now,
    ) {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Outbox,
            "a queued message may not be posted in its space",
            space = entry.space
        );
        return Ok(SendGate::Refused);
    }
    if let Some(bytes) = body(ctx.tx, entry)? {
        let body = crate::store::stored_body(&bytes)?;
        if let Payload::Report(bytes) = &body.payload
            && let Err(outcome) = verdict(crate::reporting::check_packets(
                ctx,
                entry.space,
                bytes,
                false,
            ))?
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Outbox,
                "a queued report carries evidence that does not hold",
                space = entry.space,
                outcome
            );
            return Ok(SendGate::Refused);
        }
        // A publication that lost its base is void for everybody. If it may have left, only the
        // broker can say what became of it, and what follows waits for that answer. So it goes again as
        // it is, and what it takes back is carried on once it was sequenced.
        let settles = crate::derivation::lost_publication(ctx, &body.payload)?
            && !crate::transmission::can_recall(ctx, entry)?;
        if !settles
            && let Err(outcome) =
                verdict(crate::derivation::send_check(ctx, entry.id, &body.payload))?
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Outbox,
                "the source of a queued message no longer permits it",
                space = entry.space,
                outcome
            );
            return Ok(SendGate::Refused);
        }
    }
    if ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Human
        && crate::transparent::unpublished(ctx, entry.space)?
            .iter()
            .any(|unpublished| unpublished.id == entry.id)
    {
        return Ok(SendGate::Refused);
    }
    send_gate(ctx, entry.space, Some(entry.meta.thread))
}

/// The op class a non-request message carries in its header. A control that takes something away says
/// that it is one ([`crate::state_control::takes_away`]), and the sequencer orders commits against
/// those of whoever may change authority ([`commit_rests_on`]). What members tell each other to keep
/// the space going informs.
fn default_op_class(payload: &Payload) -> OpClass {
    match (payload.kind(), payload) {
        (Kind::Control, Payload::Control(rtk_proto::ControlPayload::Domain { .. }))
            if !crate::state_control::takes_away(payload) =>
        {
            OpClass::Inform
        }
        (Kind::Control | Kind::Interrupt, _) => OpClass::Control,
        _ => OpClass::Inform,
    }
}

/// On what a commit's right rests, by outbox ID.
const COMMIT_BASIS: &str = "commit-basis";
/// The commit `id` was made under `right` as this device knows it now: the sequencer refuses it if
/// the right may be gone by the time it would be sequenced. It can wait here for long, and what
/// this device applies meanwhile does not make it any newer. `until` is when anything else it needs
/// runs out: members judge the commit at its sequenced time.
pub(crate) fn commit_rests_on(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    id: OutboxId,
    right: Option<&str>,
    until: Option<Timestamp>,
) -> Result<()> {
    let me = ctx.principal()?;
    let runs_out = right.and_then(|right| record.policy.runs_out(me, &[right], ctx.now));
    let basis = rtk_broker::wire::CommitBasis {
        after: record.cursor,
        until: runs_out.into_iter().chain(until).min(),
    };
    ctx.tx.put(COMMIT_BASIS, &id.0, &basis)
}
/// A commit under `right` is about to be made: refuse it while a change of this device's own that takes
/// the right away is on its way ahead of it. The sequencer leaves that one to its author. It is
/// refused too while this device may have lost the right without hearing of it.
pub(crate) fn require_lasting(ctx: &Ctx<'_>, record: &SpaceRecord, right: &str) -> Result<()> {
    crate::missed::require_rights_known(ctx, record.space)?;
    let me = ctx.principal()?;
    let mut policy = record.policy.clone();
    for payload in open_changes(ctx.tx, record.space, None)? {
        if let Some((name, bytes)) = crate::state_control::of(&payload) {
            crate::governance::anticipate(&mut policy, name, bytes)?;
        }
    }
    if !policy.holds_at(me, right, ctx.now) {
        return Err(Outcome::CasConflict.into());
    }
    Ok(())
}

pub(crate) fn commit_basis(
    tx: &Tx<'_>,
    id: OutboxId,
) -> Result<Option<rtk_broker::wire::CommitBasis>> {
    tx.get(COMMIT_BASIS, &id.0)
}

/// This device's own changes of authority in `space` that are still on their way, oldest first.
/// Those behind `until` are left out.
pub(crate) fn open_changes(
    tx: &Tx<'_>,
    space: SpaceId,
    until: Option<OutboxId>,
) -> Result<Vec<Payload>> {
    let mut changes = Vec::new();
    for (key, ()) in tx.scan::<()>(kind::OUTBOX_OPEN, space.as_bytes())? {
        let Some(entry) = tx.get::<OutboxEntry>(kind::OUTBOX, &key)? else {
            continue;
        };
        if Some(entry.id) == until {
            break;
        }
        if entry.meta.op_class == OpClass::Control
            && let Some(bytes) = body(tx, &entry)?
        {
            let payload = crate::store::stored_body(&bytes)?.payload;
            if crate::state_control::of(&payload)
                .is_some_and(|(name, _)| crate::state_control::changes_authority(name))
            {
                changes.push(payload);
            }
        }
    }
    Ok(changes)
}
/// Whether a change of this device's own that moves the policy generation of `space` is still on
/// its way.
pub(crate) fn generation_in_flight(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(open_changes(tx, space, None)?.iter().any(|payload| {
        crate::state_control::of(payload).is_some_and(|(name, _)| {
            [crate::authority::CONTROL, crate::space_management::CONTROL].contains(&name)
        })
    }))
}

/// This device's newest change of a space's policy or of somebody's authority there, by space.
const NEWEST_CHANGE: &str = "newest-policy-change";
pub(crate) fn note_change(ctx: &Ctx<'_>, space: SpaceId, id: OutboxId) -> Result<()> {
    ctx.tx.put(NEWEST_CHANGE, space.as_bytes(), &id)
}
/// Whether that change is not applied here yet, so that this device still judges by what it is
/// about to replace.
pub(crate) fn change_unapplied(tx: &Tx<'_>, record: &SpaceRecord) -> Result<bool> {
    let Some(id) = tx.get::<OutboxId>(NEWEST_CHANGE, record.space.as_bytes())? else {
        return Ok(false);
    };
    Ok(match load(tx, id)?.map(|entry| entry.state) {
        None | Some(EntryState::Failed(_)) => false,
        Some(EntryState::Accepted { seq, .. }) => record.cursor < seq,
        Some(_) => true,
    })
}

/// Queue an already prepared commit after everything queued before it.
pub(crate) fn queue_commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    header: SignedHeader,
    mls: Vec<u8>,
    purpose: space::CommitPurpose,
) -> Result<OutboxId> {
    let id = OutboxId(header.statement.idempotency_key.0);
    let generation = ctx.next_generation()?;
    let meta = SendMeta {
        thread: header.statement.thread,
        kind: header.statement.kind.clone(),
        op_class: header.statement.op_class,
        request_id: header.statement.request_id,
        parent_request: None,
        ancestry_digest: header.statement.ancestry_digest,
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        audience: header.statement.audience.clone(),
        wake_requested: WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: header.statement.burn_class.clone(),
        effect_class: None,
        capability_ref: None,
    };
    let entry = OutboxEntry {
        id,
        space,
        order: next_order(ctx.tx, space)?,
        created_at: ctx.now,
        meta,
        kind: EntryKind::Commit(Box::new(purpose)),
        state: EntryState::Prepared {
            header,
            mls,
            generation,
        },
    };
    store(ctx.tx, &entry)?;
    Ok(id)
}

/// The header of a control message that carries no sealed body: an MLS commit (§7.4). Its
/// AAD binds it to the commit like any other header.
pub(crate) fn commit_header(ctx: &mut Ctx<'_>, record: &mut SpaceRecord) -> Result<SignedHeader> {
    let request_id = RequestId::from_bytes(ctx.random());
    let header = PublicHeader {
        space: record.space,
        thread: record.main_thread,
        sender_device: ctx.inner.device,
        kind: Kind::Control,
        op_class: OpClass::Membership,
        request_id,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&record.space, &request_id),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket: SizeBucket(0),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: crate::space_management::thread_envelope(
            ctx.tx,
            record,
            record.main_thread,
        )?
        .retention,
        effect_class: None,
        idempotency_key: IdempotencyKey(ctx.random()),
        file_commitment: None,
        content_commitment: ContentCommitment([0; 32]),
        policy_generation: space::header_generation(ctx.tx, record)?,
        capability_ref: None,
        prev_link: record.chain_link,
    };
    sign_and_link(ctx, record, header)
}

fn sign_and_link(
    ctx: &Ctx<'_>,
    record: &mut SpaceRecord,
    header: PublicHeader,
) -> Result<SignedHeader> {
    let signed = Signed::sign(header, ctx.inner.keys().signing())?;
    let position = record
        .chain_position
        .checked_add(1)
        .ok_or_else(|| crate::store::corrupt("sender chain position"))?;
    record.chain_link = record.chain_link.next(position, &signed)?;
    record.chain_position = position;
    Ok(signed)
}

/// Prepare only the next send. Ordinary transmission must not load or encrypt an entire
/// offline backlog before the first frame can leave (§5, bounded backpressure).
pub(crate) fn prepare_space(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if crate::succession::require_ready(ctx, space).is_err() {
        note!(
            Debug,
            Step::Outbox,
            "succession prevents preparation",
            space = space
        );
        return Ok(());
    }
    let mut record = space::load(ctx.tx, space)?;
    if record.pending_commit.is_some() {
        note!(
            Debug,
            Step::Outbox,
            "membership commit pending",
            space = space
        );
        return Ok(());
    }
    // Every outbound pass comes here for a space with an open entry: one that can send nothing
    // now must not make the pass a durable commit.
    let Some(mut entry) = next_open(ctx, &record)? else {
        return Ok(());
    };
    if lift_urgent(ctx, &entry)? {
        record = space::load(ctx.tx, space)?;
        let Some(first) = next_open(ctx, &record)? else {
            return Ok(());
        };
        entry = first;
    }
    if prepare_entry(ctx, &mut record, entry)? {
        space::store(ctx.tx, &record)?;
    }
    Ok(())
}

/// `first` is next to be sent. While it waits for a person to confirm who joined, whatever takes
/// something back ([`takes_back`]) goes ahead of it and of everything that waits with it: it is no
/// use to anybody later. What waits is not sealed, so no link of the sender's chain changes place.
/// Returns whether the queue changed, and with it the space's record.
fn lift_urgent(ctx: &mut Ctx<'_>, first: &OutboxEntry) -> Result<bool> {
    let space = first.space;
    if !held_by_pre_send(ctx, first)?
        || !matches!(
            send_gate(ctx, space, Some(first.meta.thread))?,
            SendGate::Paused(_) | SendGate::Waiting(_)
        )
    {
        return Ok(false);
    }
    let mut urgent = Vec::new();
    let mut waiting = Vec::new();
    for entry in entries(ctx.tx, space)? {
        let ahead = entry.meta.kind == Kind::Control
            && matches!(entry.state, EntryState::Queued)
            && match body(ctx.tx, &entry)? {
                Some(text) => {
                    let payload = crate::store::stored_body(&text)?.payload;
                    takes_back(ctx, &entry, &payload)?
                }
                None => false,
            };
        if ahead { &mut urgent } else { &mut waiting }.push(entry.id);
    }
    if urgent.is_empty() {
        return Ok(false);
    }
    // One sealed for the members of before cannot be sent any more, and waits like the rest.
    defer_held_prepared(ctx, space)?;
    let mut order = Vec::new();
    for id in urgent.into_iter().chain(waiting) {
        order.push(load(ctx.tx, id)?.ok_or_else(|| crate::store::missing("outbox entry"))?);
    }
    // One that failed as it was taken back is not in the queue any more.
    order.retain(|entry| !matches!(entry.state, EntryState::Failed(_)));
    if order
        .iter()
        .all(|entry| matches!(entry.state, EntryState::Queued))
    {
        // Only sealed controls move ahead. Clear drafts keep their relative order, so the
        // last unpublished draft still marks the boundary, at its new position.
        let last = crate::transparent::unpublished(ctx, space)?
            .last()
            .map(|entry| entry.id);
        rearrange(ctx.tx, order)?;
        if let Some(id) = last {
            let draft =
                load(ctx.tx, id)?.ok_or_else(|| crate::store::missing("unpublished draft"))?;
            crate::transparent::hold_through(ctx, space, draft.order)?;
        }
    }
    Ok(true)
}

/// The next entry of a space that may leave it. In a contradicted space that is only this
/// device's own signed side of the conflict (§7.7), after whatever was sealed before the conflict
/// was found, which the evidence follows in the sender chain.
fn next_open(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<Option<OutboxEntry>> {
    if crate::rejoin::external_pending(record)
        && let Some(id) = record.pending_commit
    {
        return load(ctx.tx, id);
    }
    if record.is_followed() || record.state == space::SpaceState::Leaving {
        return first_open(ctx, record.space);
    }
    let tx = ctx.tx;
    let Some(evidence) = crate::newcomer::evidence(tx, record.space)? else {
        note!(
            Debug,
            Step::Outbox,
            "unfollowed space without newcomer evidence",
            space = record.space
        );
        return Ok(None);
    };
    let open = |entry: &OutboxEntry| {
        matches!(entry.state, EntryState::Prepared { .. })
            || (entry.id == evidence && matches!(entry.state, EntryState::Queued))
    };
    Ok(entries(tx, record.space)?.into_iter().find(open))
}

/// Explicit offline export may include the whole backlog, but prepares it in bounded pages.
pub(crate) fn prepare_queued(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<bool> {
    if crate::recovery_evidence::require_ready(ctx).is_err() {
        return Ok(false);
    }
    hold_unsent(ctx, space)?;
    let mut record = space::load(ctx.tx, space)?;
    if record.pending_commit.is_some() || !record.is_operational() {
        return Ok(false);
    }
    let mut prior_issue = Timestamp::UNIX_EPOCH;
    let mut after = None;
    loop {
        let page =
            ctx.tx
                .scan_after::<()>(kind::OUTBOX_OPEN, space.as_bytes(), after.as_deref(), 64)?;
        if page.is_empty() {
            break;
        }
        for (key, ()) in page {
            if let Some(entry) = ctx.tx.get(kind::OUTBOX, &key)?
                && !prepare_in_order(ctx, &mut record, entry, &mut prior_issue)?
            {
                space::store(ctx.tx, &record)?;
                return Ok(false);
            }
            after = Some(key);
        }
    }
    space::store(ctx.tx, &record)?;
    Ok(true)
}

/// Prepare the already sendable prefix for a membership commit. Held drafts remain unsealed;
/// an Add's authenticated carrier must be linked immediately before its commit.
pub(crate) fn prepare_membership(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    admission: Option<OutboxId>,
) -> Result<()> {
    defer_held_prepared(ctx, space)?;
    prepare_queued(ctx, space)?;
    if let Some(id) = admission {
        let mut record = space::load(ctx.tx, space)?;
        let entry = load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
        if !prepare_entry(ctx, &mut record, entry)? {
            return Err(Outcome::CeremonyRequired.into());
        }
        space::store(ctx.tx, &record)?;
    }
    Ok(())
}

fn defer_held_prepared(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if let Some(entry) = first_open(ctx, space)?
        && held_by_pre_send(ctx, &entry)?
        && matches!(entry.state, EntryState::Prepared { .. })
        && matches!(
            send_gate(ctx, space, Some(entry.meta.thread))?,
            SendGate::Paused(_) | SendGate::Waiting(_)
        )
    {
        // The received growth commit advanced the MLS epoch past this unaccepted send.
        // Its old ciphertext can no longer be accepted; any earlier accepted send was
        // already applied before that commit by the contiguous receive cursor. Relink the
        // unsent suffix only after maintenance, without sealing it to the larger audience.
        queue_again(ctx, entry)?;
    }
    Ok(())
}

/// The key update after a burn does not wait for what [`source_hidden`] holds back, up to a day: a text
/// that was sealed and is not at the broker is sealed again behind the update (§8.1).
fn defer_hidden(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if let Some(entry) = first_hidden(ctx, space)?
        && matches!(entry.state, EntryState::Prepared { .. })
        && crate::transmission::can_recall(ctx, &entry)?
        && !crate::transparent::went_public(ctx, space)?
    {
        queue_again(ctx, entry)?;
    }
    Ok(())
}

/// The first open message of `space`, if it waits for a burn that is ahead of the log.
fn first_hidden(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<OutboxEntry>> {
    if !crate::burn_sync::any_waiting(ctx.tx)? {
        return Ok(None);
    }
    Ok(match first_open(ctx, space)? {
        Some(entry) if matches!(entry.kind, EntryKind::Message) && source_hidden(ctx, &entry)? => {
            Some(entry)
        }
        _ => None,
    })
}

pub(crate) fn prepare_entry(
    ctx: &mut Ctx<'_>,
    record: &mut SpaceRecord,
    entry: OutboxEntry,
) -> Result<bool> {
    if !matches!(entry.state, EntryState::Queued) {
        return Ok(true);
    }
    let mut prior_issue = Timestamp::UNIX_EPOCH;
    prepare_in_order(ctx, record, entry, &mut prior_issue)
}

fn prepare_in_order(
    ctx: &mut Ctx<'_>,
    record: &mut SpaceRecord,
    mut entry: OutboxEntry,
    prior_issue: &mut Timestamp,
) -> Result<bool> {
    let space = record.space;
    if !matches!(entry.state, EntryState::Queued) {
        // A previous export may have sealed the prefix before later drafts arrived.
        if matches!(entry.state, EntryState::Prepared { .. })
            && let Some(signed) = crate::gateway_inventory::pending_inventory(ctx, &entry)?
        {
            *prior_issue = (*prior_issue).max(signed.statement.declaration.statement.issued_at);
        }
        return Ok(true);
    }
    // Its source burned after it was sealed, and then the policy changed.
    if let Some(outcome) = burn_refusal(ctx.tx, &entry)? {
        fail_burned(ctx, entry, outcome)?;
        return Ok(true);
    }
    if source_hidden(ctx, &entry)? {
        note!(
            Debug,
            Step::Outbox,
            "source hidden before sealing",
            space = space
        );
        return Ok(false);
    }
    // The answer is sealed behind its proof (§6.9), so the sequencer does not take it without the
    // proof: it refuses a link to a message it did not sequence. A proof that is refused after
    // both were sealed puts the answer back in the queue, where it fails here. Somebody offline
    // therefore sends both in one bundle (§5.1).
    if entry.meta.kind == Kind::Approval
        && let Some(proof) = ctx
            .tx
            .get::<OutboxId>(crate::approval::REQUIRED_PROOF, &entry.id.0)?
    {
        match load(ctx.tx, proof)?
            .ok_or_else(|| crate::store::missing("approval proof"))?
            .state
        {
            EntryState::Accepted { .. } | EntryState::Prepared { .. } => {}
            EntryState::Queued => {
                note!(Debug, Step::Outbox, "approval proof queued", space = space);
                return Ok(false);
            }
            EntryState::Failed(reason) => {
                entry.state = EntryState::Failed(reason);
                store(ctx.tx, &entry)?;
                return Ok(true);
            }
        }
    }
    if ctx.tx.exists(
        crate::derivation::HELD_FILES,
        &crate::derivation::held_files_key(space, entry.id),
    )? {
        note!(Debug, Step::Outbox, "files held", space = space);
        return Ok(false);
    }
    if record.pending_commit.is_some() {
        note!(
            Debug,
            Step::Outbox,
            "membership commit pending",
            space = space
        );
        return Ok(false);
    }
    // Content waits for a comparison where the space requires a recent one (§7.7).
    if named_hold(ctx, record, &entry)?
        || (crate::verification::hold(ctx, record)?.is_some() && unsealed_content(ctx.tx, &entry)?)
    {
        note!(Debug, Step::Outbox, "verification pending", space = space);
        return Ok(false);
    }
    // Content queued before a growth is sealed only for a membership this device accepted
    // (§4.3): held under `expansion: hold` until confirmed, failed if the agent's policy
    // refuses it. Nothing after it is sealed either, so the send order stays the chain order.
    if held_by_pre_send(ctx, &entry)? {
        // The gate reads the stored record; only entries sealed before this one in the same
        // transaction can have moved past it.
        if space::load(ctx.tx, space)?.chain_position != record.chain_position {
            space::store(ctx.tx, record)?;
        }
        match entry_gate(ctx, &entry)? {
            SendGate::Open => {}
            SendGate::Paused(_) | SendGate::Waiting(_) => {
                note!(
                    Debug,
                    Step::Outbox,
                    "pre-send gate holds sealing",
                    space = space
                );
                return Ok(false);
            }
            SendGate::Refused => {
                entry.state = EntryState::Failed(Outcome::PolicyDenied);
                store(ctx.tx, &entry)?;
                *record = space::load(ctx.tx, space)?;
                return Ok(true);
            }
        }
        *record = space::load(ctx.tx, space)?;
    }
    let plaintext = pending_body(ctx.tx, &entry)?;
    let mut body = crate::store::stored_body(&plaintext)?;
    if body.absolute_file_end().is_some_and(|end| end <= ctx.clock) {
        entry.state = EntryState::Failed(Outcome::TargetBurned);
        store(ctx.tx, &entry)?;
        return Ok(true);
    }
    if let Payload::Control(rtk_proto::ControlPayload::Domain { name, body: bytes }) =
        &mut body.payload
    {
        if name == crate::verification::CONTROL
            && !crate::verification::can_seal(ctx, record, bytes)?
        {
            entry.state = EntryState::Failed(Outcome::NotAdmitted);
            store(ctx.tx, &entry)?;
            return Ok(true);
        }
        match verdict(crate::gateway_inventory::prepare(
            ctx,
            record,
            name,
            bytes,
            prior_issue,
        ))? {
            Ok(Some(updated)) => {
                *bytes = updated;
                // Own acceptance and an epoch retry must read the same bytes we commit to.
                replace_queued_body(ctx.tx, &entry, &body.to_plaintext(&[])?.1)?;
            }
            Ok(None) => {}
            Err(outcome) => {
                entry.state = EntryState::Failed(outcome);
                store(ctx.tx, &entry)?;
                return Ok(true);
            }
        }
    }
    // The members compare what it says it takes away with the state it meets, which may have changed
    // while it waited.
    #[cfg(feature = "test-support")]
    let as_written = ctx.tx.exists(ALTERED_BODY, &entry.id.0)?;
    #[cfg(not(feature = "test-support"))]
    let as_written = false;
    let told = if as_written {
        Ok(false)
    } else {
        crate::custody_evidence::tell(ctx, record, Some(entry.id), &mut body.payload)
    };
    match verdict(told)? {
        Ok(true) => replace_queued_body(ctx.tx, &entry, &body.to_plaintext(&[])?.1)?,
        Ok(false) => {}
        Err(outcome) => {
            entry.state = EntryState::Failed(outcome);
            store(ctx.tx, &entry)?;
            return Ok(true);
        }
    }
    let mut burn_class = entry.meta.burn_class.clone();
    let made_of = made_of(ctx.tx, entry.id)?;
    let retention = retention_class(ctx.tx, record, (&entry, &body.payload))?;
    let made = (&body, &made_of);
    let renewed = crate::lineage::renew(ctx, record, made, retention, &mut burn_class);
    if let Err(outcome) = verdict(renewed)? {
        if outcome == Outcome::TargetBurned {
            fail_burned(ctx, entry, outcome)?;
        } else {
            entry.state = EntryState::Failed(outcome);
            store(ctx.tx, &entry)?;
        }
        return Ok(true);
    }
    entry.meta.burn_class = burn_class;
    let (bucket, padded) = body.to_plaintext(record.policy.padding())?;
    let encoded = body.encode()?;
    let meta = &entry.meta;
    let mut header = PublicHeader {
        space,
        thread: meta.thread,
        sender_device: ctx.inner.device,
        kind: meta.kind.clone(),
        op_class: meta.op_class,
        request_id: meta.request_id,
        parent_request: meta.parent_request,
        ancestry_digest: meta.ancestry_digest,
        hop_count: meta.hop_count,
        claimed_state_change: meta.claimed_state_change,
        claim_generation: meta.claim_generation,
        size_bucket: bucket,
        audience: meta.audience.clone(),
        wake_requested: meta.wake_requested,
        wake_targets: meta.wake_targets.clone(),
        budget_claim: meta.budget_claim.clone(),
        burn_class: meta.burn_class.clone(),
        retention_class: retention,
        effect_class: meta.effect_class,
        idempotency_key: entry.id.key(),
        file_commitment: body.file_commitment()?,
        content_commitment: ContentCommitment([0; 32]),
        policy_generation: space::header_generation(ctx.tx, record)?,
        capability_ref: meta.capability_ref.clone(),
        prev_link: record.chain_link,
    };
    #[cfg(feature = "test-support")]
    if let Some((retention, burn)) = ctx.tx.get(ALTERED_HEADER, &entry.id.0)? {
        header.retention_class = retention;
        header.burn_class = burn;
    }
    header.content_commitment =
        rtk_crypto::commit(&body.franking_key, &header.commitment_input()?, &encoded);
    let signed = sign_and_link(ctx, record, header)?;
    let mls = crate::transparent::frame(ctx, space, &signed, &padded)?;
    let generation = ctx.next_generation()?;
    entry.state = EntryState::Prepared {
        header: signed,
        mls,
        generation,
    };
    store(ctx.tx, &entry)?;
    Ok(true)
}

/// The class that the header of `entry`, which carries `payload`, names.
fn retention_class(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    (entry, payload): (&OutboxEntry, &Payload),
) -> Result<rtk_types::RetentionClass> {
    if crate::state_control::lasts(payload) {
        // It names no ceiling: the space's ends it all the same (§8.3).
        let floor = record.policy.envelope()?.retention.floor();
        return rtk_types::RetentionClass::new(floor, None)
            .ok_or_else(|| crate::store::corrupt("space retention envelope"));
    }
    let own = tx.get::<rtk_types::RetentionClass>("outbox-retention", &entry.id.0)?;
    Ok(send_envelope(tx, record, entry.meta.thread, own)?.retention)
}

/// A definite epoch refusal invalidates only the ciphertext. A second commit
/// can arrive during retry backoff (§10.1), so seal again at transmission or
/// bundle export. Keep the signed header, chain link and idempotency key.
pub(crate) const STALE: &str = "outbox-stale-epoch";

pub(crate) fn mark_stale(ctx: &mut Ctx<'_>, entry: OutboxEntry) -> Result<bool> {
    crate::transmission::retire_copies(ctx.tx, entry.id)?;
    ctx.tx.put(STALE, &entry.id.0, &())?;
    if let Some(outcome) = burn_refusal(ctx.tx, &entry)? {
        unlink_refused(ctx, &entry)?;
        fail_burned(ctx, entry, outcome)?;
        return Ok(true);
    }
    Ok(false)
}

fn burn_refusal(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<Option<Outcome>> {
    if tx.exists("derived-burn-pending", &entry.id.0)? {
        tx.delete("derived-burn-pending", &entry.id.0)?;
        return Ok(Some(Outcome::TargetBurned));
    }
    if tx.exists(kind::OUTBOX_REDACTED, &entry.id.0)? && tx.exists(STALE, &entry.id.0)? {
        return Ok(Some(Outcome::BurnedBeforeDelivery));
    }
    Ok(None)
}

/// Failed because what they were made of burned, while the broker may have a copy that left before, by
/// their place in the outbox. The answer to such an entry is `outcome-unknown` until the log
/// settles it.
const UNANSWERED: &str = "outbox-burned-unanswered";

/// Where the space stood when an entry in [`UNANSWERED`] was given up.
#[derive(Serialize, Deserialize)]
struct GivenUp {
    /// Which stay in the space it was: another one did not read what was sequenced in between.
    joined_at: Seq,
    epoch: u64,
    cursor: Seq,
    /// The last try in the space by then, where the broker alone had the entry: a session that began
    /// to read after it, and read to the end, knows whether the broker has it.
    tried: Option<u64>,
}

fn epoch_of(ctx: &Ctx<'_>, space: SpaceId) -> Result<u64> {
    Ok(crate::verification::last_epoch(ctx.tx, space)?.map_or(0, |(epoch, _)| epoch))
}

/// Whether a copy of `entry` that left this device was sequenced, or can still be, as far as this
/// device knows.
fn may_be_sequenced(ctx: &Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    let Some(record) = space::find(ctx.tx, entry.space)? else {
        return Ok(false);
    };
    if !entry.waits()
        || !crate::transmission::may_have_left(ctx, entry.id)?
        || crate::transmission::can_recall(ctx, entry)?
    {
        return Ok(false);
    }
    // The broker takes nothing sealed under an epoch that ended, and what it took before stood in
    // the log ahead of the commit that this device applied.
    Ok(match (&entry.state, &entry.kind) {
        (EntryState::Prepared { header, mls, .. }, EntryKind::Message) => {
            crate::transparent::epoch(&record, header, mls)? >= epoch_of(ctx, entry.space)?
        }
        _ => true,
    })
}

/// Give up `entry`, which is out of the sender chain, because what it was made of burned.
fn fail_burned(ctx: &Ctx<'_>, mut entry: OutboxEntry, outcome: Outcome) -> Result<()> {
    if may_be_sequenced(ctx, &entry)? {
        let record = space::load(ctx.tx, entry.space)?;
        let given_up = GivenUp {
            joined_at: record.joined_at,
            epoch: epoch_of(ctx, entry.space)?,
            cursor: record.cursor,
            tried: if crate::transmission::handed_on(ctx.tx, entry.id)? {
                None
            } else {
                Some(crate::transmission::generation(ctx.tx, entry.space)?)
            },
        };
        if outcome == Outcome::TargetBurned && !settles_with_words(ctx.tx, &entry)? {
            forget_words(ctx.tx, &entry)?;
        }
        let key = entry_key(entry.space, entry.order);
        ctx.tx.put(UNANSWERED, &key, &given_up)?;
    }
    entry.state = EntryState::Failed(outcome);
    store(ctx.tx, &entry)
}

/// Whether this device could not say what became of `entry` without its words if it was sequenced
/// after all: a request that others work on, a result or an edit changes more than the history.
fn settles_with_words(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    let Some(bytes) = body(tx, entry)? else {
        return Ok(false);
    };
    Ok(match crate::store::stored_body(&bytes)?.payload {
        Payload::Text(text) => text.supersedes.is_some(),
        Payload::External(_) | Payload::Control(_) => false,
        _ => true,
    })
}

fn forget_words(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<()> {
    if let Some(bytes) = body(tx, entry)? {
        crate::derivation::forget_draft(tx, &crate::store::stored_body(&bytes)?)?;
    }
    forget_body(tx, entry.id.key())
}

/// Settle the entries of `space` in [`UNANSWERED`] that the log shows by now were not sequenced. One
/// that was is restored when its place is applied ([`restore_sequenced`]). `before_read` is the last
/// try before a session began to read the space, which it has read to the end since.
fn settle_unanswered(ctx: &Ctx<'_>, space: SpaceId, before_read: Option<u64>) -> Result<()> {
    let waiting = ctx.tx.scan::<GivenUp>(UNANSWERED, space.as_bytes())?;
    if waiting.is_empty() {
        return Ok(());
    }
    let Some(record) = space::find(ctx.tx, space)? else {
        return Ok(());
    };
    let epoch = epoch_of(ctx, space)?;
    for (key, given_up) in waiting {
        if record.joined_at != given_up.joined_at
            || !(epoch > given_up.epoch
                || (given_up.tried.is_some() && before_read >= given_up.tried)
                || place_taken(ctx.tx, space, &key, given_up.cursor)?)
        {
            continue;
        }
        ctx.tx.delete(UNANSWERED, &key)?;
        if let Some(entry) = ctx.tx.get::<OutboxEntry>(kind::OUTBOX, &key)? {
            ctx.tx.delete(LOST_QUOTE, &entry.id.0)?;
            if matches!(entry.state, EntryState::Failed(Outcome::TargetBurned)) {
                forget_words(ctx.tx, &entry)?;
            }
        }
    }
    Ok(())
}

/// Whether something this device wrote after the entry at `key` was sequenced since `cursor`. It was
/// signed for the place that entry gave up.
fn place_taken(tx: &Tx<'_>, space: SpaceId, key: &[u8], cursor: Seq) -> Result<bool> {
    let mut after = key.to_vec();
    loop {
        let page =
            tx.scan_after::<OutboxEntry>(kind::OUTBOX, space.as_bytes(), Some(&after), 64)?;
        let Some((last, _)) = page.last() else {
            return Ok(false);
        };
        after.clone_from(last);
        if page.iter().any(
            |(_, entry)| matches!(entry.state, EntryState::Accepted { seq, .. } if seq > cursor),
        ) {
            return Ok(true);
        }
    }
}

/// Whether what `entry` was made of burned while a copy of it may have been sequenced, and the log
/// has not settled that.
fn burned_unanswered(ctx: &Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    settle_unanswered(ctx, entry.space, None)?;
    Ok(ctx
        .tx
        .exists(UNANSWERED, &entry_key(entry.space, entry.order))?
        || (source_burned(ctx.tx, entry)? && may_be_sequenced(ctx, entry)?))
}

/// Whether the sealed bytes of `entry` hold something made of a message that burned for everybody,
/// so that they are not handed to anybody any more.
fn source_burned(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    Ok(tx.exists("derived-burn-pending", &entry.id.0)? || excerpt_burned(tx, entry)?)
}

fn excerpt_burned(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    match tx.get::<MessageRef>(kind::OUTBOX_REDACTED, &entry.id.0)? {
        Some(target) => crate::derivation::burned_everywhere(tx, target),
        None => Ok(false),
    }
}

/// Whether a burn that arrived ahead of the log hides what `entry` is made of or quotes. It waits
/// until the log shows whether that burn counts (§8.5, §8.6).
fn source_hidden(ctx: &Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    let mut sources = made_of(ctx.tx, entry.id)?;
    if let Some(bytes) = body(ctx.tx, entry)? {
        let body = crate::store::stored_body(&bytes)?;
        if body.quote.is_some() {
            sources.extend(body.reply_to);
        }
    }
    for source in sources {
        if crate::burn_sync::hidden(ctx, source.space, source.seq)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A waiting `secret` message whose secret ended since it was queued is not sent (§7.11). One that
/// was handed to the broker before may be sequenced already, so it stays in the sender chain and
/// goes out again: its readers learn the end from the journal.
fn secret_refusal(ctx: &Ctx<'_>, entry: &OutboxEntry) -> Result<Option<Outcome>> {
    if entry.meta.kind != Kind::Secret
        || !matches!(entry.kind, EntryKind::Message)
        || !crate::transmission::can_recall(ctx, entry)?
    {
        return Ok(None);
    }
    let body = crate::store::stored_body(&pending_body(ctx.tx, entry)?)?;
    let Payload::Secret(secret) = &body.payload else {
        return Ok(None);
    };
    #[cfg(feature = "test-support")]
    if rtk_env::failpoint!("secret.message.before_release").is_err() {
        return Ok(Some(Outcome::PolicyDenied));
    }
    if crate::secret_standing::over_unsent(ctx, secret)? {
        return Ok(Some(Outcome::SecretUseDenied { reason: None }));
    }
    crate::secret_consent::unsent_refusal(ctx, secret)
}

// Both inner signatures have to match the key recipients check at
// sequencing. A rotation can leave a queued item signed by an earlier key.
fn send_audit(
    ctx: &Ctx<'_>,
    space: SpaceId,
    payload: &Payload,
) -> Result<Option<rtk_proto::SendAudit>> {
    // Fences and disclosure intents cannot establish either decision.
    let key = ctx.inner.keys().signing().verifying_key();
    Ok(match payload {
        Payload::Control(rtk_proto::ControlPayload::Domain { name, .. })
            if name == crate::governance::GRANT_CONTROL =>
        {
            let Some((_, body)) = crate::state_control::of(payload) else {
                return Ok(None);
            };
            let issued: crate::governance::Conferral<crate::governance::GrantIssuance> =
                rtk_codec::from_slice(body)?;
            let grant = issued.statement.verify(&key)?;
            (grant.device == ctx.inner.device && grant.space == space)
                .then_some(rtk_proto::SendAudit::GrantIssued)
        }
        Payload::External(value) if value.source.starts_with(rtk_delivery::UNNAMED_SOURCE) => {
            let copy: rtk_delivery::DerivedContent = rtk_codec::from_slice(&value.content)?;
            let manifest = copy.manifest.verify(&key)?;
            (manifest.projector == ctx.inner.device
                && manifest.selection.destination == space
                && manifest.declassified)
                .then_some(rtk_proto::SendAudit::Declassified)
        }
        _ => None,
    })
}

// A start belongs to the process serving its forwarder (§6.14). False
// while it owns the start, true if it stopped with an ambiguous send.
// Keep the release fence even in a build without media support.
pub(crate) const CALL_START: &str = "outbox-call-start";

fn orphaned(tx: &Tx<'_>, entry: &OutboxEntry) -> Result<bool> {
    Ok(entry.meta.kind == Kind::Control && tx.get::<bool>(CALL_START, &entry.id.0)? == Some(true))
}

pub(crate) fn abandon_start(ctx: &mut Ctx<'_>, id: OutboxId) -> Result<OutboxStatus> {
    let entry = load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
    if !entry.waits() {
        return Ok(entry.status());
    }
    if !ctx.tx.exists(CALL_START, &id.0)? {
        return Err(Outcome::PolicyDenied.into());
    }
    if withdraw(ctx, id, Outcome::TimedOut)? {
        return Ok(OutboxStatus::Failed(Outcome::TimedOut));
    }
    // A copy may already be at the sequencer. Preserve its exact link for
    // late acceptance, but never originate another copy after giving up.
    ctx.tx.put(CALL_START, &id.0, &true)?;
    Ok(OutboxStatus::Failed(Outcome::OutcomeUnknown {
        reason: None,
    }))
}

pub(crate) fn recover_starts(ctx: &mut Ctx<'_>) -> Result<()> {
    for (key, _) in ctx.tx.scan::<bool>(CALL_START, &[])? {
        let id = OutboxId(crate::store::exact(&key, "call start")?);
        abandon_start(ctx, id)?;
    }
    Ok(())
}

/// Both transports stop at a held or unlinked send. The suffix may need
/// new chain links before a later pass can send it.
pub(crate) fn for_release(
    ctx: &mut Ctx<'_>,
    mut entry: OutboxEntry,
) -> Result<Option<SendMessage>> {
    if orphaned(ctx.tx, &entry)? {
        // A late definitive refusal can now permit unlinking.
        abandon_start(ctx, entry.id)?;
        note!(Debug, Step::Outbox, "start abandoned", space = entry.space);
        return Ok(None);
    }
    let space = entry.space;
    if space::load(ctx.tx, space)?.state == space::SpaceState::Removed {
        note!(Debug, Step::Outbox, "removed from space", space);
        return Ok(None);
    }
    if crate::transmission::settling(ctx.tx, entry.id)? {
        note!(Debug, Step::Outbox, "settlement pending at release", space);
        return Ok(None);
    }
    if read_blocked(ctx, space)? {
        return Ok(None);
    }
    let mut declaration = None;
    let mut audit = None;
    let mut parent_proof = None;
    let mut unproven = false;
    let mut refusal = match burn_refusal(ctx.tx, &entry)? {
        Some(outcome) => Some(outcome),
        None if excerpt_burned(ctx.tx, &entry)? => {
            // The next pass seals it again without the excerpt.
            if crate::transmission::can_recall(ctx, &entry)? {
                note!(
                    Debug,
                    Step::Outbox,
                    "resealing without burned excerpt",
                    space = entry.space
                );
                return Ok(None);
            }
            Some(Outcome::BurnedBeforeDelivery)
        }
        None => secret_refusal(ctx, &entry)?,
    };
    // Both online release and offline bundles must wait for the source ledger
    // and the signed destination list. A refused control cannot leave a permanent hold.
    if refusal.is_none() {
        let declaration = ctx.tx.get::<crate::derivation::Declaration>(
            crate::derivation::PROJECTION_DECLARATION,
            &entry.id.0,
        )?;
        let disclosure = ctx
            .tx
            .get::<OutboxId>("fork-disclosure-carrier", &entry.id.0)?;
        for carrier in [disclosure, declaration.and_then(|(_, _, id)| id)]
            .into_iter()
            .flatten()
        {
            let control = load(ctx.tx, carrier)?
                .ok_or_else(|| crate::store::missing("projection disclosure"))?;
            match control.state {
                EntryState::Accepted { seq, .. }
                    if space::load(ctx.tx, control.space)?.cursor >= seq => {}
                EntryState::Failed(outcome) => {
                    refusal = Some(outcome);
                    break;
                }
                _ => {
                    note!(
                        Debug,
                        Step::Outbox,
                        "projection disclosure pending",
                        space = entry.space
                    );
                    return Ok(None);
                }
            }
        }
        if refusal.is_none()
            && let Some((source, target, _)) = declaration
        {
            refusal = verdict(crate::egress::authorize(ctx, source, target))?.err();
        }
    }
    if refusal.is_none() && source_hidden(ctx, &entry)? {
        note!(
            Debug,
            Step::Outbox,
            "source hidden at release",
            space = entry.space
        );
        return Ok(None);
    }
    if refusal.is_none()
        && matches!(entry.kind, EntryKind::Message)
        && let Some(bytes) = body(ctx.tx, &entry)?
    {
        let mut body = crate::store::stored_body(&bytes)?;
        if matches!(&body.payload, Payload::Control(rtk_proto::ControlPayload::Domain {name, ..}) if name == crate::derivation::CONSENT_CONTROL)
            && !crate::transmission::can_recall(ctx, &entry)?
            && (!crate::consent::usable(ctx)?
                || verdict(crate::derivation::send_check(ctx, entry.id, &body.payload))?.is_err())
        {
            // Like a burned draft, an obsolete disclosure grant must never be sent
            // again. Only the sequenced log can settle a copy already handed over.
            let retire = match &body.payload {
                Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) => {
                    crate::consent::usable(ctx)? || crate::derivation::grants_consent(name, body)?
                }
                _ => false,
            };
            if retire {
                crate::derivation::given_up(ctx, entry.space, entry.id, &body.payload)?;
                unlink_refused(ctx, &entry)?;
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Consent,
                    "withheld obsolete publication pending sequenced evidence",
                    space = entry.space
                );
                fail_burned(ctx, entry, Outcome::PolicyDenied)?;
                return Ok(None);
            }
        }
        if crate::derivation::strip_withdrawn_bridges(ctx, &mut body.payload)? {
            // Preserve the outbox id and generation. Never replace a signature
            // while the broker could still accept the original.
            if crate::transmission::can_recall(ctx, &entry)? {
                unseal_suffix(ctx, &mut entry)?;
                // A widening that loses its bridge here takes something away now.
                entry.meta.op_class = default_op_class(&body.payload);
                store(ctx.tx, &entry)?;
                replace_queued_body(ctx.tx, &entry, &body.to_plaintext(&[])?.1)?;
            }
            note!(
                Debug,
                Step::Outbox,
                "withdrawn bridge in draft",
                space = entry.space
            );
            return Ok(None);
        }
        if let Some(opening) = body.file_opening.take() {
            declaration = Some((opening, body.file_uses()?));
        }
        let record = space::load(ctx.tx, entry.space)?;
        for source in crate::derivation::source_spaces(ctx, &body)? {
            if crate::receive::waiting_at_cursor(ctx.tx, source)? {
                note!(
                    Debug,
                    Step::Outbox,
                    "source waiting at cursor",
                    space = entry.space
                );
                return Ok(None);
            }
        }
        match verdict(
            check_mechanisms(ctx, &record, entry.meta.thread, &body.payload, &body.refs).and_then(
                |()| {
                    // Both a live send and a signed courier export must still
                    // satisfy the parent's current boundary and restrictions.
                    if let Some(origin) = ctx
                        .tx
                        .get::<SpaceId>(crate::ops::FOREIGN_PARENT, &entry.id.0)?
                    {
                        let request = entry
                            .meta
                            .parent_request
                            .ok_or(Outcome::DependencyMissing)?;
                        let held = crate::ops::parent_record(ctx, entry.space, request)?;
                        if held.space != origin
                            || crate::receive::waiting_at_cursor(ctx.tx, origin)?
                            || rtk_codec::to_vec(&crate::safety::constraints(
                                ctx, origin, request,
                            )?)? != body.lineage.parent_constraints
                        {
                            return Err(Outcome::PolicyInputStale.into());
                        }
                        // Ask again once the server has said what its replaced key vouched for.
                        let Some(vouched) =
                            crate::server_keys::shown_to_others(ctx, &held.annotation)?
                        else {
                            unproven = true;
                            return Ok(None);
                        };
                        parent_proof = Some(Box::new(rtk_proto::ParentProof {
                            vouched,
                            header: held.header,
                            annotation: held.annotation,
                        }));
                    } else if matches!(body.payload, Payload::Request(_))
                        && let Some(parent) = entry.meta.parent_request
                    {
                        let held = crate::request::require(ctx.tx, entry.space, parent)?;
                        crate::safety::require_current(ctx, &held)?;
                    }
                    send_audit(ctx, entry.space, &body.payload)
                },
            ),
        )? {
            Ok(event) => audit = event,
            Err(outcome) => refusal = Some(outcome),
        }
        if unproven {
            note!(
                Debug,
                Step::Outbox,
                "parent proof pending",
                space = entry.space
            );
            return Ok(None);
        }
    }
    if refusal.is_none() && held_by_pre_send(ctx, &entry)? {
        match entry_gate(ctx, &entry)? {
            SendGate::Open => {}
            SendGate::Paused(_) | SendGate::Waiting(_) => {
                note!(
                    Debug,
                    Step::Outbox,
                    "pre-send gate holds release",
                    space = entry.space
                );
                return Ok(None);
            }
            SendGate::Refused => refusal = Some(Outcome::PolicyDenied),
        }
    }
    if let Some(outcome) = refusal {
        // A local change of mind cannot invalidate a signed export. Keep
        // the link and withhold the bytes pending an authoritative answer.
        // A burned source (§8.8) is final: this entry is never sent again, so
        // its link would hold up every later send of this device in the space.
        // If an earlier copy arrives after all, `restore_sequenced` follows it.
        let burned = matches!(
            outcome,
            Outcome::TargetBurned | Outcome::BurnedBeforeDelivery
        );
        if !burned && !crate::transmission::can_recall(ctx, &entry)? {
            note!(
                Debug,
                Step::Outbox,
                "refused export awaits settlement",
                space = entry.space
            );
            return Ok(None);
        }
        note!(
            Debug,
            Step::Outbox,
            "release refused",
            space = entry.space,
            outcome
        );
        unlink_refused(ctx, &entry)?;
        if burned {
            fail_burned(ctx, entry, outcome)?;
        } else {
            entry.state = EntryState::Failed(outcome);
            store(ctx.tx, &entry)?;
        }
        return Ok(None);
    }
    if ctx.tx.exists(STALE, &entry.id.0)? {
        refresh_stale(ctx, &mut entry)?;
    }
    let EntryState::Prepared {
        header,
        mls,
        generation,
    } = entry.state
    else {
        note!(
            Debug,
            Step::Outbox,
            "entry not prepared",
            space = entry.space
        );
        return Ok(None);
    };
    if matches!(entry.kind, EntryKind::Message) {
        let record = space::load(ctx.tx, entry.space)?;
        crate::transparent::epoch(&record, &header, &mls)?;
    }
    let file_instruction = if let Some((opening, uses)) = declaration {
        let Some(key) = crate::attachment::sealing_key(ctx, entry.space)? else {
            note!(
                Debug,
                Step::Outbox,
                "file key unavailable",
                space = entry.space
            );
            return Ok(None);
        };
        Some(rtk_proto::files::FileInstruction::seal(
            &key,
            &header,
            &mls,
            &opening,
            &uses,
            ctx.clock,
            ctx.inner.keys().signing(),
        )?)
    } else {
        if header.statement.file_commitment.is_some() {
            note!(
                Debug,
                Step::Outbox,
                "missing file instruction",
                space = entry.space
            );
            return Ok(None);
        }
        None
    };
    Ok(Some(SendMessage {
        file_instruction,
        audit,
        parent_proof,
        header,
        mls,
        device_generation: generation,
    }))
}

fn refresh_stale(ctx: &mut Ctx<'_>, entry: &mut OutboxEntry) -> Result<()> {
    let EntryState::Prepared { mls, header, .. } = &entry.state else {
        return Ok(());
    };
    let epoch = crate::endpoint::with_space_mls(ctx, entry.space, |p, v| {
        Ok(Group::from_space(entry.space).info(p, v)?.epoch)
    })?;
    let record = space::load(ctx.tx, entry.space)?;
    if crate::transparent::epoch(&record, header, mls)? == epoch {
        return Ok(());
    }
    let plaintext = pending_body(ctx.tx, entry)?;
    let body = crate::store::stored_body(&plaintext)?;
    // Padded below to what the header says, whatever the space pads to by now.
    let (_, mut padded) = body.to_plaintext(&[])?;
    if let EntryState::Prepared {
        header,
        mls,
        generation,
    } = &mut entry.state
    {
        let signed_len = usize::try_from(header.statement.size_bucket.0)
            .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
        if padded.len() > signed_len {
            return Err(Outcome::HeaderMismatch.into());
        }
        padded.resize(signed_len, 0);
        *mls = crate::transparent::frame(ctx, entry.space, header, &padded)?;
        *generation = ctx.next_generation()?;
    }
    // Another export can have left between two rotations during backoff.
    // Keep STALE for the next rotation and the quote check until admission.
    crate::transmission::retire_copies(ctx.tx, entry.id)?;
    store(ctx.tx, entry)
}

/// Commit a self-update: after a burn, so the epoch whose keys sealed the burned message ends and
/// those keys are erased (§8.1), and on schedule, so that a copy of this device's keys stops
/// opening the space (§7.4). Waits while another commit of this device is pending.
fn erase(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    let owed = record.erasure_pending || record.leaf_renewal_due(ctx.inner.device, ctx.now);
    if !owed || record.pending_commit.is_some() || !record.is_followed() {
        return Ok(());
    }
    defer_held_prepared(ctx, space)?;
    defer_hidden(ctx, space)?;
    // Drain earlier sends through the bounded send window before linking the update. Bulk
    // preparation here would encrypt the whole offline backlog inside one send transaction.
    if let Some(entry) = first_open(ctx, space)?
        && (!matches!(entry.state, EntryState::Queued)
            || !(source_hidden(ctx, &entry)?
                || matches!(
                    entry_gate(ctx, &entry)?,
                    SendGate::Paused(_) | SendGate::Waiting(_)
                )))
    {
        return Ok(());
    }
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Client,
        "the keys that sealed a burned message are renewed",
        space
    );
    let mut record = space::load(ctx.tx, space)?;
    record.erasure_pending = false;
    let header = commit_header(ctx, &mut record)?;
    let keys = ctx.inner.keys();
    let signer = keys.mls();
    let commit = with_space_mls(ctx, space, |p, v| {
        Ok(Group::from_space(space).self_update(p, signer, &header, v)?)
    })?;
    let id = queue_commit(ctx, space, header, commit, space::CommitPurpose::Update)?;
    record.pending_commit = Some(id);
    space::store(ctx.tx, &record)
}

/// What a pass over the outbox was working on when it failed: the space, and the first open
/// entry of it, which is the entry a space's sends wait for. A client charges a failed pass to it.
#[derive(Default)]
pub(crate) struct Working {
    at: std::sync::Mutex<(Option<SpaceId>, Option<OutboxId>)>,
    /// The first fault of this endpoint that kept a space's self-removes from being queued. The
    /// pass goes on without them, so that the other spaces send, and reports it with its result.
    unqueued: std::sync::Mutex<Option<PreparationFault>>,
}

impl Working {
    fn space(&self, space: SpaceId) {
        *self
            .at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (Some(space), None);
    }

    fn entry(&self, entry: Option<OutboxId>) {
        self.at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1 = entry;
    }

    /// The pass finished: a failure after it (the commit) is not tied to anything it worked on.
    fn finished<T>(&self, result: Result<T>) -> Result<T> {
        if result.is_ok() {
            *self
                .at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (None, None);
        }
        result
    }

    fn get(&self) -> (Option<SpaceId>, Option<OutboxId>) {
        *self
            .at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The self-removes of `space` could not be queued because of `error`.
    fn unqueued(&self, space: SpaceId, error: SdkError) {
        self.unqueued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(PreparationFault {
                space: Some(space),
                entry: None,
                error,
            });
    }

    fn take_unqueued(&self) -> Option<PreparationFault> {
        self.unqueued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// A pass over the outbox that failed because of this endpoint's own storage or runtime, with
/// what it was working on.
pub(crate) struct PreparationFault {
    pub space: Option<SpaceId>,
    pub entry: Option<OutboxId>,
    pub error: SdkError,
}

/// Correlations to forget and spaces to check for a lost acceptance.
pub(crate) struct Retired {
    pub ids: Vec<OutboxId>,
    pub reread: Vec<(SpaceId, Seq)>,
    pub keys: Vec<SpaceId>,
}

/// What the session has read and applied. A fresh read may reconcile an
/// earlier uncertain send, but never a send admitted after that read.
pub(crate) struct Reading {
    /// Scope preparation as well as admission. An unrelated connection cannot
    /// resolve an exhausted send with its own reading of a different space.
    pub subscribed: Option<BTreeSet<SpaceId>>,
    pub after: Option<SpaceId>,
    pub applied: std::collections::BTreeMap<SpaceId, Seq>,
    pub before_read: std::collections::BTreeMap<SpaceId, u64>,
    pub reserved: BTreeSet<OutboxId>,
}

fn read_blocked(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    if crate::contradiction::lost(ctx.tx, space)? {
        note!(Debug, Step::Outbox, "broker record regressed", space);
        return Ok(true);
    }
    let waiting = crate::receive::waiting_at_cursor(ctx.tx, space)?;
    if waiting {
        note!(Debug, Step::Outbox, "waiting at delivery cursor", space);
    }
    Ok(waiting)
}

/// The next frames to send: per space, the first entry not yet accepted, once prepared. Sends
/// in one space go one at a time in their sender-chain order, so a refusal never strands a
/// later message whose `prev_link` names a message that was never sequenced (§8.6).
///
/// Each space is released on its own. One that is `unread`, which this device has not read up to
/// where it stands, sends nothing, and neither does one whose record the broker lost. Two things wait
/// for another space: a disclosing copy for the record of the disclosure in its source space, and
/// any copy until its source space is read, because a burn of the source or its author's
/// withdrawn consent may be what was not read (§8.8). Everything else that has an order, burns,
/// endings and this device's own statements included, has it within one space. Only the loss of
/// the broker's record of this device itself holds every space (§4.6).
fn sendable<T>(
    ctx: &mut Ctx<'_>,
    limit: usize,
    working: &Working,
    session: Option<&Reading>,
    keys: &mut Vec<SpaceId>,
    mut select: impl FnMut(&mut Ctx<'_>, SpaceId, OutboxId) -> Result<Option<T>>,
) -> Result<Vec<(T, SendMessage)>> {
    // Device loss holds every route. Startup comparison is per space below,
    // so an installed successor can proceed while home is unavailable.
    if crate::contradiction::device_lost(ctx.tx)? {
        note!(Debug, Step::Outbox, "device loss holds all sends");
        return Ok(Vec::new());
    }
    crate::safety::forward_changes(ctx)?;
    let mut out = Vec::new();
    let rotating = crate::device_rotation::under_way(ctx.tx)?;
    let mut spaces = space::all(ctx.tx)?;
    if let Some(after) = session.and_then(|reading| reading.after) {
        let next = spaces.partition_point(|space| space.space <= after);
        spaces.rotate_left(next);
    }
    let mut unread = BTreeSet::new();
    if session.is_some() {
        unread.extend(crate::sequencer::waiting(ctx)?);
        // A copy can depend on another live route. Its source must
        // have been read for the same stay, including after readmission.
        for record in &spaces {
            if !ctx
                .inner
                .read_to_end
                .contains(&record.space, Some(record.joined_at))
            {
                unread.insert(record.space);
            }
        }
    }
    for space in spaces {
        if session
            .and_then(|reading| reading.subscribed.as_ref())
            .is_some_and(|set| !set.contains(&space.space))
        {
            note!(
                Debug,
                Step::Outbox,
                "session does not subscribe to space",
                space = space.space
            );
            continue;
        }
        if crate::succession::require_ready(ctx, space.space).is_err() {
            note!(
                Debug,
                Step::Outbox,
                "succession not ready",
                space = space.space
            );
            continue;
        }
        // Only the session that resumed this destination may send it.
        let closed = |ctx: &Ctx<'_>| -> Result<bool> {
            let applied =
                session.is_none_or(|read| read.applied.get(&space.space) == Some(&space.joined_at));
            let unread = unread.contains(&space.space);
            if !applied || unread {
                note!(
                    Debug,
                    Step::Outbox,
                    "session still catching up",
                    space = space.space,
                    applied,
                    unread
                );
                return Ok(true);
            }
            read_blocked(ctx, space.space)
        };
        let before_read = session.and_then(|read| read.before_read.get(&space.space).copied());
        if ctx.tx.any_with_prefix(UNANSWERED, space.space.as_bytes())? {
            let before_read = if closed(ctx)? { None } else { before_read };
            settle_unanswered(ctx, space.space, before_read)?;
        }
        crate::consent::retry_marker(ctx, &space)?;
        // Most spaces have nothing to do in most passes. Each step below reads the space's whole
        // record again, so tell those apart first.
        if !rotating
            && !space.erasure_pending
            && !space.leaf_renewal_due(ctx.inner.device, ctx.now)
            && !ctx
                .tx
                .any_with_prefix(kind::OUTBOX_OPEN, space.space.as_bytes())?
            && !crate::space_management::anyone_leaving(ctx.tx, space.space)?
        {
            continue;
        }
        if closed(ctx)? {
            continue;
        }
        // What waits for a burn is not tried again, so only this read shows that its last try did not
        // arrive, and that others may go ahead of it.
        if before_read.is_some()
            && let Some(entry) = first_hidden(ctx, space.space)?
            && !session.is_some_and(|reading| reading.reserved.contains(&entry.id))
            && !crate::transmission::settling(ctx.tx, entry.id)?
        {
            crate::transmission::absent(ctx, &entry, before_read)?;
        }
        hold_unsent(ctx, space.space)?;
        // A device-key rotation goes first; a space whose leaf already took the new key waits
        // until the endpoint signs with it (§4.5).
        crate::device_rotation::step(ctx, space.space)?;
        if crate::device_rotation::holds(ctx.tx, space.space)? {
            note!(
                Debug,
                Step::Outbox,
                "device rotation pending",
                space = space.space
            );
            continue;
        }
        working.space(space.space);
        working.entry(first_open(ctx, space.space)?.map(|entry| entry.id));
        // A failed self-remove must not block unrelated spaces (§5). Roll back its MLS and
        // outbox writes together before continuing the outbound pass. A fault of this endpoint's
        // own storage or runtime is passed on with the pass's result, for the client to count
        // (§10.1: retries are bounded): the self-remove is not queued while it lasts.
        ctx.tx.raw().execute_batch("SAVEPOINT self_remove")?;
        if let Err(error) = crate::space_management::queue_self_removes(ctx, space.space) {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO self_remove; RELEASE self_remove")?;
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Outbox,
                "self-remove could not be queued",
                space = space.space,
                outcome = error.outcome()
            );
            if !crate::receive::item_error(&error) {
                working.unqueued(space.space, error);
            }
            continue;
        }
        ctx.tx.raw().execute_batch("RELEASE self_remove")?;
        erase(ctx, space.space)?;
        if space.state == space::SpaceState::Leaving {
            cancel_refused(ctx, space.space)?;
        }
        if let Some(entry) = first_open(ctx, space.space)? {
            use crate::transmission::Decision;
            let before_read =
                before_read.filter(|_| session.is_some_and(|r| !r.reserved.contains(&entry.id)));
            // A full read after the last try can release a signed consent
            // that this device alone could deliver. A bundle stays fenced.
            if before_read.is_some()
                && entry.meta.kind == Kind::Control
                && !crate::transmission::settling(ctx.tx, entry.id)?
                && let Some(bytes) = body(ctx.tx, &entry)?
                && let Payload::Control(rtk_proto::ControlPayload::Domain { name, .. }) =
                    &crate::store::stored_body(&bytes)?.payload
                && matches!(
                    name.as_str(),
                    crate::derivation::CONSENT_CONTROL | crate::derivation::WIDENING_CONTROL
                )
                && !crate::consent::usable(ctx)?
            {
                crate::transmission::absent(ctx, &entry, before_read)?;
            }
            let decision = if source_burned(ctx.tx, &entry)? {
                // It is not tried again. An answer to its last try may be on the way; without one the
                // space is read again before the entry is given up.
                let in_flight = session.is_some_and(|r| r.reserved.contains(&entry.id));
                if in_flight || crate::transmission::settling(ctx.tx, entry.id)? {
                    note!(
                        Debug,
                        Step::Outbox,
                        "burned source awaits settlement",
                        space = space.space
                    );
                    continue;
                }
                crate::transmission::absent(ctx, &entry, before_read)?;
                Decision::Send
            } else {
                crate::transmission::decision(ctx, &entry, before_read)?
            };
            match decision {
                Decision::Send => {}
                Decision::Wait => continue,
                Decision::Fail(reason) => {
                    fail_refused(ctx, entry, reason)?;
                    continue;
                }
            }
        }
        prepare_space(ctx, space.space)?;
        let record = space::load(ctx.tx, space.space)?;
        let next = next_open(ctx, &record)?;
        working.entry(next.as_ref().map(|entry| entry.id));
        if let Some(entry) = &next
            && crate::derivation::copied_from(ctx, entry, &unread)?
        {
            note!(
                Debug,
                Step::Outbox,
                "copy awaits source read",
                space = space.space
            );
            continue;
        }
        if record.state == space::SpaceState::Leaving {
            let leave = crate::space_management::own_leave(ctx, space.space)?;
            // The leave, and before it what may have been sequenced when it was asked for.
            let goes = match &next {
                Some(entry) if Some(entry.id) == leave => true,
                Some(entry) => crate::transmission::may_have_left(ctx, entry.id)?,
                None => false,
            };
            if !goes {
                note!(Debug, Step::Outbox, "leaving space", space = space.space);
                continue;
            }
        }
        if let Some(entry) = &next
            && crate::space_management::native_commit(ctx.tx, entry.id)?
        {
            note!(
                Debug,
                Step::Outbox,
                "commit uses native route",
                space = space.space
            );
            continue;
        }
        if let Some(entry) = next {
            let id = entry.id;
            if matches!(&entry.state,EntryState::Prepared{header,..} if header.statement.file_commitment.is_some())
                && crate::attachment::sealing_key(ctx, entry.space)?.is_none()
            {
                note!(
                    Debug,
                    Step::Outbox,
                    "requesting file key",
                    space = space.space
                );
                keys.push(entry.space);
                continue;
            }
            let Some(message) = for_release(ctx, entry)? else {
                continue;
            };
            let Some(selected) = select(ctx, space.space, id)? else {
                continue;
            };
            out.push((selected, message));
            if out.len() >= limit {
                note!(Debug, Step::Outbox, "send batch full", space = space.space);
                return Ok(out);
            }
        }
    }
    Ok(out)
}

/// Send `released`, which this device has not sent, under the space's policy of now. A header
/// signed under an earlier one would be refused for good.
pub(crate) fn sign_again(ctx: &mut Ctx<'_>, released: Vec<OutboxEntry>) -> Result<()> {
    for entry in released {
        if matches!(entry.state, EntryState::Prepared { .. })
            && crate::transmission::can_recall(ctx, &entry)?
        {
            return queue_again(ctx, entry);
        }
    }
    Ok(())
}

/// Withdraw `withdrawn`, which this device has not sent.
pub(crate) fn withdraw_unsent(ctx: &mut Ctx<'_>, withdrawn: Vec<OutboxEntry>) -> Result<()> {
    for entry in withdrawn.into_iter().rev() {
        // To unlink a later one queued this one again.
        let Some(mut entry) = load(ctx.tx, entry.id)?.filter(OutboxEntry::waits) else {
            continue;
        };
        if !crate::transmission::can_recall(ctx, &entry)? {
            continue;
        }
        unlink_refused(ctx, &entry)?;
        entry.state = EntryState::Failed(Outcome::BurnedBeforeDelivery);
        store(ctx.tx, &entry)?;
        forget_body(ctx.tx, entry.id.key())?;
    }
    Ok(())
}

/// Cancel everything this device has not sent in `space`, or does not know to be sequenced, once it
/// signs nothing more there.
pub(crate) fn cancel_space_sends(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    for entry in entries(ctx.tx, space)?.into_iter().rev() {
        cancel(ctx, entry)?;
    }
    Ok(())
}

/// A fresh opening ends retries. Its verified inspection excluded any
/// pending MLS commit. Other sends may have reached the discarded tail.
pub(crate) fn retire_sends(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    cancel_unsent(ctx, space)?;
    for mut entry in entries(ctx.tx, space)?.into_iter().rev() {
        if matches!(entry.kind, EntryKind::Commit(_)) {
            cancel(ctx, entry)?;
        } else if entry.waits() {
            entry.state = EntryState::Failed(Outcome::OutcomeUnknown { reason: None });
            store(ctx.tx, &entry)?;
        }
    }
    Ok(())
}

/// Cancel what surely was not sequenced in `space`. What may have been stays, with everything
/// signed before it: whatever this device signs next follows it, or the members would find two of
/// its messages in one place of its chain (§6.3).
pub(crate) fn cancel_unsent(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut sent = false;
    for entry in entries(ctx.tx, space)?.into_iter().rev() {
        let attempted = !crate::transmission::can_recall(ctx, &entry)?;
        sent |= attempted;
        if !sent || (matches!(entry.state, EntryState::Queued) && !attempted) {
            cancel(ctx, entry)?;
        }
    }
    Ok(())
}

/// Of what was sent before this device asked to leave `space`, cancel what turned out not to be
/// sequenced: the leave waits behind it, and nothing else is said there any more.
fn cancel_refused(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let Some(leave) = crate::space_management::own_leave(ctx, space)? else {
        return Ok(());
    };
    let Some(leave) = load(ctx.tx, leave)? else {
        return Ok(());
    };
    for entry in entries(ctx.tx, space)?.into_iter().rev() {
        if entry.order < leave.order && crate::transmission::can_recall(ctx, &entry)? {
            cancel(ctx, entry)?;
        }
    }
    Ok(())
}

fn cancel(ctx: &mut Ctx<'_>, mut entry: OutboxEntry) -> Result<()> {
    if matches!(
        entry.state,
        EntryState::Queued | EntryState::Prepared { .. }
    ) {
        unlink_refused(ctx, &entry)?;
        if matches!(entry.kind, EntryKind::Commit(_)) {
            crate::space::commit_refused(ctx, &entry)?;
        }
        entry.state = EntryState::Failed(Outcome::PolicyDenied);
        store(ctx.tx, &entry)?;
    }
    Ok(())
}

/// The first entry this device signed in the space of `id` before it and that is not settled yet:
/// `id` follows it in the chain.
pub(crate) fn signed_before(ctx: &Ctx<'_>, id: OutboxId) -> Result<Option<OutboxId>> {
    let Some(entry) = load(ctx.tx, id)? else {
        return Ok(None);
    };
    let earlier = entries(ctx.tx, entry.space)?.into_iter().find(|earlier| {
        earlier.order < entry.order && matches!(earlier.state, EntryState::Prepared { .. })
    });
    Ok(earlier.map(|earlier| earlier.id))
}

/// Take back a queued entry that never left this device: it fails with `reason` and is not sent any
/// more. `false` if it may have been sequenced.
pub(crate) fn withdraw(ctx: &mut Ctx<'_>, id: OutboxId, reason: Outcome) -> Result<bool> {
    let Some(mut entry) = load(ctx.tx, id)? else {
        return Ok(false);
    };
    let unsent =
        matches!(entry.kind, EntryKind::Message) && crate::transmission::can_recall(ctx, &entry)?;
    if unsent {
        unlink_refused(ctx, &entry)?;
        entry.state = EntryState::Failed(reason);
        store(ctx.tx, &entry)?;
        forget_body(ctx.tx, rtk_proto::IdempotencyKey(entry.id.0))?;
    }
    Ok(unsent)
}

pub(crate) fn fail_refused(
    ctx: &mut Ctx<'_>,
    mut entry: OutboxEntry,
    reason: Outcome,
) -> Result<()> {
    unlink_refused(ctx, &entry)?;
    if matches!(entry.kind, EntryKind::Commit(_)) {
        space::commit_refused(ctx, &entry)?;
        crate::space_management::self_remove_refused(ctx, entry.space, entry.id)?;
    }
    entry.state = EntryState::Failed(reason);
    store(ctx.tx, &entry)
}

/// The broker finally refused a prepared entry (§8.6): it was never sequenced, so this device's
/// sender chain steps back over it, and every later prepared entry is linked again behind the
/// last sequenced one. A later commit cannot be relinked (its MLS commit binds its header): it is
/// discarded and its operation fails `epoch-stale`, to be made again.
pub(crate) fn unlink_refused(ctx: &mut Ctx<'_>, refused: &OutboxEntry) -> Result<()> {
    let EntryState::Prepared { header, .. } = &refused.state else {
        return Ok(());
    };
    let mut record = space::load(ctx.tx, refused.space)?;
    record.chain_link = header.statement.prev_link;
    record.chain_position = record.chain_position.saturating_sub(1);
    let mut later = Vec::new();
    for entry in entries(ctx.tx, refused.space)? {
        if entry.order > refused.order && matches!(entry.state, EntryState::Prepared { .. }) {
            later.push(entry);
        }
    }
    for mut entry in later {
        record.chain_position = record.chain_position.saturating_sub(1);
        match entry.kind {
            EntryKind::Message => match burn_refusal(ctx.tx, &entry)? {
                Some(outcome) => {
                    fail_burned(ctx, entry, outcome)?;
                    continue;
                }
                None => unseal(ctx, &mut entry)?,
            },
            EntryKind::Commit(_) => {
                space::store(ctx.tx, &record)?;
                space::commit_refused(ctx, &entry)?;
                record = space::load(ctx.tx, refused.space)?;
                entry.state = EntryState::Failed(Outcome::EpochStale);
            }
        }
        store(ctx.tx, &entry)?;
    }
    space::store(ctx.tx, &record)
}

impl Endpoint {
    /// Take back an ordinary text before any possible acceptance (§5.1).
    /// A copy outside this device, including an exported bundle, cannot be
    /// recalled. Never unlink a send with an outstanding or uncertain answer.
    pub async fn withdraw_text(&self, id: OutboxId) -> Result<bool> {
        self.run_changed(move |ctx| {
            let entry = load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
            if entry.meta.kind != Kind::Text || entry.meta.claimed_state_change.is_some() {
                return Err(Outcome::PolicyDenied.into());
            }
            withdraw(ctx, id, Outcome::BurnedBeforeDelivery)
        })
        .await
    }

    /// Prepare a bounded batch for an endpoint transport driver. Applies the current
    /// membership hold, epoch, burn and authority gates even to previously prepared entries.
    /// Returned ciphertexts retain their idempotency keys until the broker acknowledges them.
    pub async fn outbox_batch(&self, limit: usize) -> Result<Vec<(OutboxId, SendMessage)>> {
        if limit == 0 || limit > 128 {
            return Err(Outcome::Overloaded.into());
        }
        self.run(move |ctx| {
            let batch = sendable(
                ctx,
                limit,
                &Working::default(),
                None,
                &mut Vec::new(),
                |_, _, id| Ok(Some(id)),
            )?;
            for (id, _) in &batch {
                crate::transmission::exported(ctx.tx, *id)?;
            }
            Ok(batch)
        })
        .await
    }

    /// [`outbox_batch`](Self::outbox_batch) for the broker client, which bounds its retries of a
    /// message it fails to prepare: a failure names the space and the entry it was working on. A
    /// pass that went on without a space's self-removes, because of a fault of this endpoint,
    /// returns what it prepared with that fault. Only spaces with an applied read send.
    pub(crate) async fn prepare_sends(
        &self,
        window: usize,
        pending: Vec<crate::transmission::Admission>,
        mut reading: Reading,
    ) -> std::result::Result<
        (
            Retired,
            Vec<(crate::transmission::Admission, SendMessage)>,
            Option<PreparationFault>,
        ),
        PreparationFault,
    > {
        let working = std::sync::Arc::new(Working::default());
        let at = working.clone();
        self.run(move |ctx| {
            let prepared = (|| {
                // Redrive intent and admission share the fence: no later pass can discard
                // the acknowledgment of a send this pass admitted (PRD §10.1).
                let mut retired = Retired {
                    ids: crate::transmission::take_redrives(ctx, reading.subscribed.as_ref())?,
                    reread: Vec::new(),
                    keys: Vec::new(),
                };
                let mut slots = window;
                let mut used = std::collections::BTreeMap::new();
                let mut away = 0usize;
                for admission in pending {
                    if retired.ids.contains(&admission.id) {
                        continue;
                    }
                    if admission.pending(ctx, &mut retired.reread)? {
                        slots = slots.saturating_sub(1);
                        if let Some(peer) = crate::sequencer::partner(ctx.tx, admission.space)? {
                            *used
                                .entry(rtk_proto::BrokerId::from_key(&peer.key))
                                .or_insert(0usize) += 1;
                            away += 1;
                        }
                    } else {
                        retired.ids.push(admission.id);
                    }
                }
                if slots == 0 {
                    note!(Debug, Step::Outbox, "send window full");
                    return Ok((retired, Vec::new()));
                }
                for (space, _) in &retired.reread {
                    reading.applied.remove(space);
                }
                // Silent partners leave one slot for home, and one partner
                // can occupy at most half of the admission window.
                let ready = sendable(
                    ctx,
                    slots,
                    &at,
                    Some(&reading),
                    &mut retired.keys,
                    |ctx, space, id| {
                        if reading.reserved.contains(&id) && !retired.ids.contains(&id) {
                            note!(Debug, Step::Outbox, "entry already reserved", space = space);
                            return Ok(None);
                        }
                        let count = crate::sequencer::partner(ctx.tx, space)?.map(|peer| {
                            used.entry(rtk_proto::BrokerId::from_key(&peer.key))
                                .or_default()
                        });
                        if count
                            .as_deref()
                            .is_some_and(|n| *n >= window / 2 || away >= window.saturating_sub(1))
                        {
                            note!(
                                Debug,
                                Step::Outbox,
                                "partner send window full",
                                space = space
                            );
                            return Ok(None);
                        }
                        at.space(space);
                        at.entry(Some(id));
                        let admission = crate::transmission::admit(ctx, id)?;
                        if let Some(count) = count
                            && admission.is_some()
                        {
                            *count += 1;
                            away += 1;
                        }
                        Ok(admission)
                    },
                )?;
                Ok((retired, ready))
            })();
            at.finished(prepared)
        })
        .await
        .map(|(retired, ready)| (retired, ready, working.take_unqueued()))
        .map_err(|error| {
            let (space, entry) = working.get();
            PreparationFault {
                space,
                entry,
                error,
            }
        })
    }

    /// Queue a message. It is `durably-queued` when this returns; a connected
    /// [`BrokerClient`](crate::BrokerClient) sends it.
    pub async fn send(&self, compose: Compose) -> Result<OutboxId> {
        self.run_changed(move |ctx| queue(ctx, compose)).await
    }

    /// Resolve a message retry before preparing uploads or claiming an attachment view.
    /// A miss reserves nothing. send_idempotent rechecks in the queue transaction.
    pub async fn message_submission(
        &self,
        space: SpaceId,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<Option<OutboxId>> {
        self.inspect(move |ctx| replay_idempotent(ctx, space, key, intent))
            .await
    }

    /// Queue a caller-authored message once, including across daemon restarts. `intent` is the
    /// digest of the complete canonical surface request, including all options and its operation
    /// name. Reusing `key` in this device and space with another intent returns `cas-conflict`.
    /// This maps caller retries onto the SDK outbox's immutable wire idempotency key.
    pub async fn send_idempotent(
        &self,
        compose: Compose,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            submit_idempotent(ctx, compose.space, key, intent, |ctx| queue(ctx, compose))
        })
        .await
    }

    /// The same for a message that failed before it was sent: it is queued anew under its key.
    pub async fn requeue_idempotent(
        &self,
        compose: Compose,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let space = compose.space;
            if let Some(id) = submission(ctx, space, key, intent, true)? {
                return Ok(id);
            }
            // Rebind in the queue transaction. A queue failure rolls back
            // the deletion and concurrent recovery sees the new entry.
            ctx.tx
                .delete(SUBMISSIONS, &submission_key(ctx, space, key))?;
            submit_idempotent(ctx, space, key, intent, |ctx| queue(ctx, compose))
        })
        .await
    }

    /// Where an outbox entry stands.
    pub async fn outbox_status(&self, id: OutboxId) -> Result<OutboxStatus> {
        self.run(move |ctx| status(ctx, id)).await
    }

    /// The audience confirmation holding this draft or the draft ahead of it (§4.3).
    /// Keep the proposal for the deciding device. Inspecting a queue never
    /// acknowledges a change or consumes a notice on its author's behalf.
    pub async fn outbox_confirmation(&self, id: OutboxId) -> Result<Option<rtk_types::ProposalId>> {
        self.run(move |ctx| {
            let Some(entry) = load(ctx.tx, id)? else {
                return Ok(None);
            };
            if !matches!(entry.state, EntryState::Queued)
                || ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Human
            {
                return Ok(None);
            }
            let space = entry.space;
            let record = space::load(ctx.tx, space)?;
            if record.is_operational()
                && record.pending_commit.is_none()
                && !crate::contradiction::lost(ctx.tx, space)?
                && !crate::receive::waiting_at_cursor(ctx.tx, space)?
                && let Some(first) = first_open(ctx, space)?
                && matches!(first.state, EntryState::Queued)
                && held_by_pre_send(ctx, &first)?
                && let SendGate::Paused(id) = send_gate(ctx, space, Some(first.meta.thread))?
            {
                return Ok(Some(id));
            }
            Ok(None)
        })
        .await
    }

    /// The original verdict of this endpoint's register write (§6.13), even
    /// after a later write replaces it. Pending sends report durably-queued.
    pub async fn register_write_result(
        &self,
        space: SpaceId,
        id: OutboxId,
    ) -> Result<(Generation, Seq)> {
        self.run(move |ctx| {
            let entry = load(ctx.tx, id)?
                .filter(|entry| entry.space == space && entry.meta.kind == Kind::State)
                .ok_or(Outcome::NotFound)?;
            if let EntryState::Accepted {
                annotation, seq, ..
            } = entry.state
            {
                return Ok((annotation.statement.generation, seq));
            }
            match status(ctx, id)? {
                OutboxStatus::Queued => Err(Outcome::DurablyQueued.into()),
                OutboxStatus::Held(outcome) | OutboxStatus::Failed(outcome) => Err(outcome.into()),
                OutboxStatus::Accepted { .. } => Err(crate::store::corrupt("register acceptance")),
            }
        })
        .await
    }

    /// Why this send ended with `outcome`, in words where this device knows what helps.
    pub async fn send_refusal(&self, id: OutboxId, outcome: Outcome) -> SdkError {
        if outcome != Outcome::PolicyDenied {
            return outcome.into();
        }
        let left_behind = self
            .run(move |ctx| {
                let entry = load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
                let server: Option<rtk_crypto::VerifyingKey> = ctx.tx.get(UPLOADED_TO, &id.0)?;
                Ok(match server {
                    Some(server) => server != crate::sequencer::key(ctx, entry.space)?,
                    None => false,
                })
            })
            .await;
        match left_behind {
            Ok(true) => SdkError::RecoveryStep {
                outcome,
                reason: "Not sent. This conversation moved to a new server while the message waited, and its file was still on the old one. Attach the file again and send a new message.",
            },
            Ok(false) => outcome.into(),
            Err(error) => error,
        }
    }

    /// Where an outbox entry stands, or `None` where its source burned and the log can still show
    /// what became of it.
    pub(crate) async fn known_status(&self, id: OutboxId) -> Result<Option<OutboxStatus>> {
        self.run(move |ctx| {
            let entry = load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
            if !known_removal(ctx, &entry) && burned_unanswered(ctx, &entry)? {
                return Ok(None);
            }
            status(ctx, id).map(Some)
        })
        .await
    }

    /// Why the wake an accepted entry asked for was not granted as asked (§11.2), or `None`.
    pub async fn wake_outcome(&self, id: OutboxId) -> Result<Option<Outcome>> {
        self.run(move |ctx| wake_outcome(ctx.tx, id)).await
    }

    /// The lowest wake an accepted entry was granted among those it asked to wake.
    pub async fn wake_granted(&self, id: OutboxId) -> Result<WakeLevel> {
        self.run(move |ctx| {
            let entry = load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            Ok(match entry.state {
                EntryState::Accepted { annotation, .. } => {
                    effective_wake(ctx.tx, &annotation.statement)?
                }
                _ => WakeLevel::None,
            })
        })
        .await
    }

    /// The sequenced reference of an accepted outbox entry.
    pub async fn sent_ref(&self, id: OutboxId) -> Result<MessageRef> {
        self.run(move |ctx| {
            let entry = load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if orphaned(ctx.tx, &entry)?
                || known_removal(ctx, &entry)
                || burned_unanswered(ctx, &entry)?
            {
                return Err(Outcome::OutcomeUnknown { reason: None }.into());
            }
            match entry.state {
                EntryState::Accepted { annotation, .. } => Ok(annotation.statement.message_ref()),
                EntryState::Failed(outcome) => Err(SdkError::Outcome(outcome)),
                _ if crate::transmission::exhausted(ctx, id)? => {
                    Err(crate::transmission::final_refusal(ctx, id)?
                        .unwrap_or(Outcome::OutcomeUnknown { reason: None })
                        .into())
                }
                _ => Err(SdkError::Outcome(Outcome::DurablyQueued)),
            }
        })
        .await
    }
}

/// Validate a composed request's E2/E3 key presence the way recipients will (§6.3).
pub(crate) fn check_effect_key(effect_class: Option<EffectClass>, key: bool) -> Result<()> {
    let external = matches!(effect_class, Some(EffectClass::E2 | EffectClass::E3));
    if external != key {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    Ok(())
}

/// What waits and was made of a message that burned loses its words at once. A prepared entry keeps its
/// immutable header until the sender drains it, where ordinary chain-unlinking runs. Its words stay
/// only where a copy may have been sequenced and this device needs them to follow it, and no longer
/// than until the log settles that ([`settle_unanswered`]).
pub(crate) fn burn_draft(ctx: &Ctx<'_>, id: OutboxId) -> Result<()> {
    let Some(mut entry) = load(ctx.tx, id)? else {
        return Ok(());
    };
    match entry.state {
        EntryState::Accepted { .. } => Ok(()),
        EntryState::Failed(_) => {
            let key = entry_key(entry.space, entry.order);
            if ctx.tx.exists(UNANSWERED, &key)? {
                // Given up for the excerpt it lost, it is now one whose source burned: if it was
                // sequenced after all, its place is followed as such.
                if !settles_with_words(ctx.tx, &entry)? {
                    forget_words(ctx.tx, &entry)?;
                }
                entry.state = EntryState::Failed(Outcome::TargetBurned);
                return store(ctx.tx, &entry);
            }
            // One that was refused for another reason keeps its words until now.
            forget_body(ctx.tx, id.key())
        }
        EntryState::Queued => fail_burned(ctx, entry, Outcome::TargetBurned),
        EntryState::Prepared { .. } => {
            if !(may_be_sequenced(ctx, &entry)? && settles_with_words(ctx.tx, &entry)?) {
                forget_words(ctx.tx, &entry)?;
            }
            ctx.tx.put("derived-burn-pending", &id.0, &())
        }
    }
}

pub(crate) fn status(ctx: &Ctx<'_>, id: OutboxId) -> Result<OutboxStatus> {
    let entry = load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if orphaned(ctx.tx, &entry)? || known_removal(ctx, &entry) || burned_unanswered(ctx, &entry)? {
        return Ok(OutboxStatus::Failed(Outcome::OutcomeUnknown {
            reason: None,
        }));
    }
    // The entry stands whatever became of the space's record.
    if let Ok(record) = space::load(ctx.tx, entry.space)
        && (crate::verification::hold(ctx, &record)?.is_some() || named_hold(ctx, &record, &entry)?)
        && unsent_content(ctx, &entry)?
    {
        return Ok(OutboxStatus::Held(Outcome::VerificationStale));
    }
    if crate::transparent::unpublished(ctx, entry.space)?
        .iter()
        .any(|unpublished| unpublished.id == id)
    {
        return Ok(OutboxStatus::Held(Outcome::CeremonyRequired));
    }
    let status = entry.status();
    if status == OutboxStatus::Queued
        && let Some(outcome) = crate::sequencer::held(ctx, entry.space)?
    {
        return Ok(OutboxStatus::Held(outcome));
    }
    if status == OutboxStatus::Queued && crate::transmission::exhausted(ctx, id)? {
        return Ok(OutboxStatus::Failed(
            crate::transmission::final_refusal(ctx, id)?
                .unwrap_or(Outcome::OutcomeUnknown { reason: None }),
        ));
    }
    Ok(status)
}

/// Status queries can still report the outbox's own evidence when the
/// space is unreadable. Redrive requires the strict check below.
fn known_removal(ctx: &Ctx<'_>, entry: &OutboxEntry) -> bool {
    unresolved_removal(ctx, entry).unwrap_or(false)
}

fn unresolved_removal(ctx: &Ctx<'_>, entry: &OutboxEntry) -> Result<bool> {
    Ok(entry.waits()
        && space::find(ctx.tx, entry.space)?.is_some_and(|r| r.state == space::SpaceState::Removed))
}

fn redrive_entry(ctx: &mut Ctx<'_>, id: OutboxId) -> Result<()> {
    let entry = load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
    if !matches!(entry.state, EntryState::Prepared { .. }) {
        return Err(Outcome::PolicyDenied.into());
    }
    if unresolved_removal(ctx, &entry)? {
        return Err(Outcome::NotAdmitted.into());
    }
    match entry_gate(ctx, &entry)? {
        SendGate::Open => {}
        SendGate::Paused(proposal) => return Err(SdkError::CeremonyRequired(proposal)),
        SendGate::Waiting(_) | SendGate::Refused => return Err(Outcome::PolicyDenied.into()),
    }
    let record = space::load(ctx.tx, entry.space)?;
    let bytes = pending_body(ctx.tx, &entry)?;
    crate::store::stored_body(&bytes)?;
    if ctx.tx.exists(kind::OUTBOX_REDACTED, &entry.id.0)?
        || ctx.tx.exists("derived-burn-pending", &entry.id.0)?
    {
        return Err(Outcome::TargetBurned.into());
    }
    if let EntryState::Prepared { header, .. } = &entry.state {
        // A redrive asks for the reservation. Only delivery can prove it was made.
        rtk_retention::policy::check_send(
            &crate::space_management::message_envelope(ctx.tx, &record, &header.statement)?,
            &header.statement.burn_class,
            ctx.now,
        )?;
    }
    crate::transmission::redrive(ctx, entry.id)
}

impl Endpoint {
    /// Resolve the caller's original surface idempotency key, including ordinary prose,
    /// before redriving the same immutable outbox entry (PRD §10.1, §25 C1).
    pub async fn redrive_submission(
        &self,
        space: SpaceId,
        idempotency_key: RequestId,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let submission: Submission = ctx
                .tx
                .get(SUBMISSIONS, &submission_key(ctx, space, idempotency_key))?
                .ok_or(Outcome::NotFound)?;
            if load(ctx.tx, submission.outbox)?.is_none_or(|entry| entry.space != space) {
                return Err(Outcome::TargetMismatch.into());
            }
            redrive_entry(ctx, submission.outbox)
        })
        .await
    }
}

/// The retention and burn class that a test puts into the header of an outbox entry, by its ID.
#[cfg(feature = "test-support")]
const ALTERED_HEADER: &str = "test-altered-header";
#[cfg(feature = "test-support")]
const ALTERED_BODY: &str = "test-altered-body";
#[cfg(feature = "test-support")]
impl crate::Endpoint {
    /// Test support: whether this endpoint has still to send something to `space`, or to renew its
    /// keys there.
    pub async fn owes(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let open = ctx.tx.scan::<()>(kind::OUTBOX_OPEN, space.as_bytes())?;
            Ok(record.erasure_pending || record.pending_commit.is_some() || !open.is_empty())
        })
        .await
    }

    /// Test support: queue `compose` under a header with this retention and burn class, as a modified
    /// client would.
    pub async fn send_under(
        &self,
        compose: Compose,
        (retention, burn): (rtk_types::RetentionClass, HeaderBurnClass),
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let id = queue(ctx, compose)?;
            let mut entry = load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            entry.meta.burn_class = burn.clone();
            store(ctx.tx, &entry)?;
            ctx.tx.put(ALTERED_HEADER, &id.0, &(retention, burn))?;
            Ok(id)
        })
        .await
    }

    /// Test support: queue `compose` and change its body before it is sealed, as a modified client
    /// would.
    pub async fn send_altered(
        &self,
        compose: Compose,
        alter: impl FnOnce(&mut SealedBody) + Send + 'static,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let id = queue(ctx, compose)?;
            let entry = load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let mut body = crate::store::stored_body(&pending_body(ctx.tx, &entry)?)?;
            alter(&mut body);
            replace_queued_body(ctx.tx, &entry, &body.to_plaintext(&[])?.1)?;
            ctx.tx.put(ALTERED_BODY, &id.0, &())?;
            Ok(id)
        })
        .await
    }

    /// Test support: give up this device's commit in `space` before it is sent, as a client that
    /// stops then does.
    pub async fn abandon_commit(&self, space: SpaceId) -> Result<()> {
        self.refuse_commit(space, Outcome::EpochStale).await
    }

    /// Test support: the pending commit received a definite refusal before it was sent.
    pub async fn refuse_commit(&self, space: SpaceId, outcome: Outcome) -> Result<()> {
        self.run_changed(move |ctx| {
            let id = space::load(ctx.tx, space)?
                .pending_commit
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let entry = load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            fail_refused(ctx, entry, outcome)
        })
        .await
    }
}
