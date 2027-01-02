//! Burns that follow a request's closure (PRD §6.5, §8.4 `on-operational-close` and
//! `on-dispute-close`, §8.6).
//!
//! What this endpoint still shows is decided by the request's own lifecycle, which it derives from
//! sealed statements or authenticated transitions whose bodies are gone. The sequencer sees only the state changes that signed headers claim, so
//! a tombstone is checked against those and signed force-close notices. Members with the
//! full request also require the local lifecycle to agree on dispute closure.
use rtk_env::log::{self, note};
use rtk_proto::{HeaderBurnClass, PublicHeader, SignedAnnotation, SignedHeader, Tombstone};
use rtk_retention::integrity::RequestClosure;
use rtk_retention::request::{Author, RequestParties, RequestTimeline};
use rtk_types::{
    BurnClass, BurnTrigger, HeaderDigest, Kind, PrincipalId, RequestId, Seq, SpaceId, Timestamp,
};

use crate::Result;
use crate::endpoint::{Ctx, Endpoint};
use crate::receive::{MessageRecord, MessageStatus};
use crate::store::Tx;

/// Only closure facts travel to a new reader. No history row, text, operation,
/// evidence, effect key or authority to execute is reconstructed from this state.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Pending {
    parent: Option<RequestId>,
    parties: RequestParties,
    timeline: RequestTimeline,
}

pub(crate) type Snapshot = std::collections::BTreeMap<RequestId, Pending>;

const ACTIVE: &str = "request-handoff";

/// Retire finished timelines at a common sequencer cut, never by a reader's clock.
/// Keep the same bounded set at old and new holders across subsequent admissions.
pub(crate) fn epoch(tx: &Tx<'_>, space: SpaceId, at: Timestamp) -> Result<()> {
    let mut kept = Snapshot::new();
    for (id, pending) in snapshot(tx, space)? {
        if pending
            .timeline
            .closes_at(BurnTrigger::OnDisputeClose)?
            .is_none_or(|end| end > at)
        {
            kept.insert(id, pending);
        }
    }
    rebuild(tx, space, &kept)
}

/// Only edges with both ends in the confirmed cut survive. Older private
/// request records can still verify their own burns.
fn rebuild(tx: &Tx<'_>, space: SpaceId, kept: &Snapshot) -> Result<()> {
    for table in [ACTIVE, CHILD, PARENT] {
        tx.delete_prefix(table, space.as_bytes())?;
    }
    for (id, pending) in kept {
        tx.put(ACTIVE, &crate::request::key(space, *id), &())?;
        if let Some(parent) = pending.parent.filter(|parent| kept.contains_key(parent)) {
            child(tx, space, parent, *id)?;
        }
    }
    Ok(())
}

fn active(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<bool> {
    tx.exists(ACTIVE, &crate::request::key(space, request))
}

pub(crate) fn snapshot(tx: &Tx<'_>, space: SpaceId) -> Result<Snapshot> {
    let mut result = Snapshot::new();
    // Bound both the scan and its contribution to the Welcome. Missing facts
    // retain the normal dependency-missing refusal.
    let mut budget = 128 * 1024usize;
    for (key, ()) in tx.scan_after::<()>(ACTIVE, space.as_bytes(), None, 1024)? {
        let (request, pending) = pending(tx, &key)?;
        let Some(left) = budget.checked_sub(16 + rtk_codec::to_vec(&pending)?.len()) else {
            break;
        };
        budget = left;
        result.insert(request, pending);
    }
    Ok(result)
}

fn pending(tx: &Tx<'_>, key: &[u8]) -> Result<(RequestId, Pending)> {
    let request = RequestId::from_bytes(
        *key.last_chunk::<16>()
            .ok_or_else(|| crate::store::corrupt(PARTIES))?,
    );
    let pending = Pending {
        parent: tx.get(PARENT, key)?,
        parties: tx.require(PARTIES, key, "request parties")?,
        timeline: tx
            .get::<RequestTimeline>(TIMELINE, key)?
            .unwrap_or_default(),
    };
    Ok((request, pending))
}

pub(crate) fn install(tx: &Tx<'_>, space: SpaceId, snapshot: &Snapshot) -> Result<()> {
    put(tx, space, snapshot)?;
    for (request, pending) in snapshot {
        let key = crate::request::key(space, *request);
        tx.put(ADMITTED, &key, &pending.timeline)?;
    }
    Ok(())
}
fn put(tx: &Tx<'_>, space: SpaceId, snapshot: &Snapshot) -> Result<()> {
    rebuild(tx, space, snapshot)?;
    for (request, pending) in snapshot {
        let key = crate::request::key(space, *request);
        tx.put(PARTIES, &key, &pending.parties)?;
        tx.put(TIMELINE, &key, &pending.timeline)?;
    }
    Ok(())
}

/// What was recorded of requests since the state that a missed control would be judged on, by space
/// and position. It is kept as long as that state is ([`crate::missed`]).
const SINCE: &str = "request-close-since";

/// One position that bears on a request.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) enum Step {
    /// A signed header of this principal.
    Header(PrincipalId),
    /// The sequencer's notice that it closed the request.
    Forced(RequestId, HeaderDigest, Timestamp),
    /// Compaction removed the history row. The sequencer's annotation survives separately.
    Compacted(PrincipalId, Box<SignedHeader>),
}

fn keep(tx: &Tx<'_>, space: SpaceId, seq: Seq, step: Step) -> Result<()> {
    if crate::missed::goes_back(tx, space)? {
        tx.put(SINCE, &crate::store::seq_key(space, seq), &step)?;
    }
    Ok(())
}
/// Keep only the header needed by an open replay, until its cut is forgotten.
pub(crate) fn compact(tx: &Tx<'_>, key: &[u8]) -> Result<()> {
    if let Some(Step::Header(sender)) = tx.get(SINCE, key)? {
        let held: MessageRecord =
            tx.require(crate::store::kind::MESSAGE, key, "request replay header")?;
        tx.put(SINCE, key, &Step::Compacted(sender, Box::new(held.header)))?;
    }
    Ok(())
}

pub(crate) fn since(tx: &Tx<'_>, space: SpaceId) -> Result<std::collections::BTreeMap<Seq, Step>> {
    tx.scan::<Step>(SINCE, space.as_bytes())?
        .into_iter()
        .map(|(key, step)| {
            let seq = crate::store::exact(&key[16..], "position of a request's change")?;
            Ok((Seq(u64::from_be_bytes(seq)), step))
        })
        .collect()
}
pub(crate) fn forget_since(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete_prefix(SINCE, space.as_bytes())
}

/// Every request of `space` that members compare, without the bound of a handoff.
pub(crate) fn all(tx: &Tx<'_>, space: SpaceId) -> Result<Snapshot> {
    let mut all = Snapshot::new();
    for (key, ()) in tx.scan::<()>(ACTIVE, space.as_bytes())? {
        let (request, pending) = pending(tx, &key)?;
        all.insert(request, pending);
    }
    Ok(all)
}
/// Go back to `cut`: a request that began since begins again with [`again`].
pub(crate) fn restore(tx: &Tx<'_>, space: SpaceId, cut: &Snapshot) -> Result<()> {
    for (key, ()) in tx.scan::<()>(ACTIVE, space.as_bytes())? {
        tx.delete(PARTIES, &key)?;
        tx.delete(TIMELINE, &key)?;
    }
    put(tx, space, cut)
}
/// Take `step` at `seq` once more, now that the state before it is what the members hold. Who may
/// claim follows from that state, and members compare what a request came to. The work itself never
/// waited for this: it follows the claims in the order of the log.
pub(crate) fn again(ctx: &mut Ctx<'_>, space: SpaceId, seq: Seq, step: &Step) -> Result<()> {
    match step {
        Step::Forced(request, digest, at) => force(ctx.tx, space, *request, *digest, *at),
        Step::Header(sender) => {
            let held = crate::receive::message(ctx.tx, space, seq)?
                .ok_or_else(|| crate::store::missing("request replay header"))?;
            take(ctx, &held.annotation, &held.header, *sender, true)
        }
        Step::Compacted(sender, header) => {
            let annotation = crate::receive::shown(ctx.tx, space, seq)?
                .ok_or_else(|| crate::store::missing("request replay annotation"))?;
            if annotation.statement.header_digest != header.digest()? {
                return Err(crate::store::corrupt("request replay header"));
            }
            take(ctx, &annotation, header, *sender, true)
        }
    }
}

const PARENT: &str = "closure-parent";
const CHILD: &str = "closure-child";

fn child(tx: &Tx<'_>, space: SpaceId, parent: RequestId, id: RequestId) -> Result<()> {
    tx.put(PARENT, &crate::request::key(space, id), &parent)?;
    let mut key = crate::request::key(space, parent);
    key.extend_from_slice(id.as_bytes());
    tx.put(CHILD, &key, &id)
}

const ADMITTED: &str = "admission-request-timeline";
const TIMELINE: &str = "request-timeline";
const STATEMENT: &str = "request-close-statement";
const PARTIES: &str = "request-parties";
/// The messages that burn with a request, by request and position.
const DEPENDENT: &str = "request-dependent";
/// The requests whose state changed since [`settle`] looked at them.
const CHANGED: &str = "request-changed";
/// A requester stop sequenced after a possible change of claim rights. The local lifecycle
/// keeps the stop even if replay finds a running claim. Only the repaired timeline can then
/// establish the close and the start of its dispute window.
const PROVISIONAL: &str = "request-provisional-stop";

/// Check a resolution body against the same appointment as the signed timeline.
pub(crate) fn proves_resolution(
    tx: &Tx<'_>,
    header: &PublicHeader,
    sender: PrincipalId,
    at: Timestamp,
) -> Result<bool> {
    let Some(change @ rtk_proto::StateChange::AppointedResolve(_)) = header.claimed_state_change
    else {
        return Ok(false);
    };
    let target = (header.space, header.subject_request());
    let Some(mut parties) =
        tx.get::<RequestParties>(PARTIES, &crate::request::key(target.0, target.1))?
    else {
        return Ok(false);
    };
    Ok(parties.take_in(
        target,
        change,
        Author {
            device: header.sender_device,
            principal: sender,
            may_claim: false,
        },
        header.claim_generation,
        at,
    )?)
}

fn statement_key(space: SpaceId, request: RequestId, header: HeaderDigest) -> Vec<u8> {
    let mut key = crate::request::key(space, request).to_vec();
    key.extend_from_slice(header.as_bytes());
    key
}

/// Follow the request that `header` belongs to, from the signed header alone, as the sequencer does:
/// whether a member could read or accept the body changes nothing about it. A state change counts
/// only from whom [`RequestParties`] lets make it.
pub(crate) fn record(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    sender: PrincipalId,
) -> Result<()> {
    let at = &annotation.statement;
    keep(ctx.tx, at.space, at.seq, Step::Header(sender))?;
    take(ctx, annotation, header, sender, false)
}

/// `again` says that this position is judged once more: then what it did to the work itself stands.
fn take(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    sender: PrincipalId,
    again: bool,
) -> Result<()> {
    let statement = &header.statement;
    let (space, request) = (statement.space, statement.subject_request());
    let annotated = &annotation.statement;
    let at = annotated.delivered_at;
    let key = crate::request::key(space, request);
    if burns_with_request(statement) {
        ctx.tx.put(
            DEPENDENT,
            &dependent_key(space, request, annotated.seq),
            &(),
        )?;
        ctx.tx.put(CHANGED, &key, &())?;
    }
    let policy = crate::space::load(ctx.tx, space)?.policy;
    let author = Author {
        device: statement.sender_device,
        principal: sender,
        may_claim: policy.holds_at(sender, "claim", at),
    };
    let parties = ctx.tx.get::<RequestParties>(PARTIES, &key)?;
    if statement.kind == Kind::Request && parties.is_none() {
        ctx.tx.put(ACTIVE, &key, &())?;
        if let Some(parent) = annotated.local_parent(statement)
            && active(ctx.tx, space, parent)?
        {
            child(ctx.tx, space, parent, request)?;
        }
        ctx.tx.put(PARTIES, &key, &RequestParties::new(author))?;
        if let Some(timeline) = RequestTimeline::submitted(statement.claimed_state_change) {
            ctx.tx.put(TIMELINE, &key, &timeline)?;
        }
    }
    let (Some(change), Some(mut parties)) = (statement.claimed_state_change, parties) else {
        return Ok(());
    };
    let transition = parties.transition(change, statement.claim_generation, at);
    let counts = parties.take_in(
        (space, request),
        change,
        author,
        statement.claim_generation,
        at,
    )?;
    if matches!(change, rtk_proto::StateChange::Appoint(_)) {
        return ctx.tx.put(PARTIES, &key, &parties);
    }
    if !counts {
        note!(
            Refused,
            log::Step::Message,
            "a change of a request by somebody who may not make it counts for nothing",
            space,
            request,
            principal = author.principal,
            device = author.device,
            may_claim = author.may_claim,
            seq = annotated.seq
        );
        return Ok(());
    }
    // Header-only replay never restores a note or evidence. All signers
    // must have been members allowed to post at the transition's position.
    let item = crate::receive::message(ctx.tx, space, annotated.seq)?;
    let replay = item.as_ref().is_some_and(|item| {
        matches!(
            item.status,
            MessageStatus::Burned | MessageStatus::Withheld | MessageStatus::NotAddressed
        )
    }) && policy.posts(sender, &statement.kind, statement.thread, at)
        && crate::space::shown_roster(ctx, space)?
            .iter()
            .any(|m| m.device == author.device && m.principal == sender);
    if !again && replay && statement.kind == Kind::Progress {
        crate::request::apply_claim(ctx, statement, sender, at)?;
    }
    // A decline can itself confirm a pending stop. A control queued
    // while claimed can also arrive after the holder has already declined.
    // A missing appointment can also cause a readable body to be declined.
    // A verified resolution still applies when that appointment is gone.
    if !again
        && (replay
            || matches!(
                transition,
                rtk_proto::StateChange::Dispute
                    | rtk_proto::StateChange::ResolveDispute
                    | rtk_proto::StateChange::AppointedResolve(_)
            )
            || (transition == rtk_proto::StateChange::Cancel
                && item.as_ref().is_some_and(MessageRecord::has_content)))
    {
        crate::request_lifecycle::follow(ctx, statement, request, transition, sender, at)?;
    }
    let cancels_tree = sender == parties.requester()
        && statement.claim_generation == rtk_types::Generation(0)
        && matches!(
            change,
            rtk_proto::StateChange::Cancel | rtk_proto::StateChange::CancelDescendants
        );
    let provisional = !again
        && cancels_tree
        && crate::missed::hole(ctx.tx, space)?.is_some_and(|hole| hole < annotated.seq);
    if provisional {
        ctx.tx.put(PROVISIONAL, &key, &annotated.seq)?;
    }
    if !again && cancels_tree && replay {
        crate::safety::stop_known(ctx, space, request)?;
    }
    if !again
        && transition == rtk_proto::StateChange::Cancel
        && (cancels_tree || change == rtk_proto::StateChange::Decline)
    {
        crate::safety::released(ctx, space, request, at)?;
    }
    if cancels_tree && active(ctx.tx, space, request)? {
        let mut pending = vec![request];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(parent) = pending.pop() {
            if !seen.insert(parent) || seen.len() > rtk_delivery::CancellationTree::MAX_REQUESTS {
                return Err(rtk_types::Outcome::Malformed.into());
            }
            for (_, id) in ctx
                .tx
                .scan::<RequestId>(CHILD, &crate::request::key(space, parent))?
            {
                pending.push(id);
                let child = crate::request::key(space, id);
                let Some(mut party) = ctx.tx.get::<RequestParties>(PARTIES, &child)? else {
                    continue;
                };
                if provisional {
                    ctx.tx.put(PROVISIONAL, &child, &annotated.seq)?;
                }
                let closed = party.cancel(at);
                ctx.tx.put(PARTIES, &child, &party)?;
                if closed {
                    // A repeated control preserves the original cleanup plan,
                    // but this can be the first evidence the child's lease ended.
                    if !again {
                        crate::safety::released(ctx, space, id, at)?;
                    }
                    force(ctx.tx, space, id, annotated.header_digest, at)?;
                    // A local stop alone never closes a child across a cut.
                    // Both live and header-only cancellations use these edges.
                    if !again && (replay || item.as_ref().is_some_and(MessageRecord::has_content)) {
                        crate::request_lifecycle::follow(
                            ctx,
                            statement,
                            id,
                            rtk_proto::StateChange::Cancel,
                            sender,
                            at,
                        )?;
                    }
                }
            }
        }
    }
    let before = ctx
        .tx
        .get::<RequestTimeline>(TIMELINE, &key)?
        .unwrap_or_default();
    let mut timeline = before;
    if transition == rtk_proto::StateChange::Decline {
        // Only the coordinator sees every revocation at this position.
        // Its signed verdict counts only after the holder's lease, signature
        // and generation have passed take_in above.
        if annotated.claim_exhausted {
            // The decline released the last lease. Close the fence too,
            // so a later cancellation cannot restart the dispute window.
            parties.cancel(at);
            timeline.exhausted(annotated.header_digest, at);
            crate::request::exhausted(ctx, statement, at)?;
        }
    } else {
        timeline.record(transition, annotated.header_digest, at);
    }
    ctx.tx.put(PARTIES, &key, &parties)?;
    if timeline == before {
        return Ok(());
    }
    ctx.tx.put(TIMELINE, &key, &timeline)?;
    ctx.tx.put(CHANGED, &key, &())?;
    ctx.tx.put(
        STATEMENT,
        &statement_key(space, request, annotated.header_digest),
        &annotated.seq,
    )
}

/// The caller has verified the signature and payload binding of the sequencer's notice at `seq`.
pub(crate) fn forced(
    tx: &Tx<'_>,
    (space, seq): (SpaceId, Seq),
    request: RequestId,
    digest: HeaderDigest,
    at: Timestamp,
) -> Result<()> {
    keep(tx, space, seq, Step::Forced(request, digest, at))?;
    force(tx, space, request, digest, at)
}

fn force(
    tx: &Tx<'_>,
    space: SpaceId,
    request: RequestId,
    digest: HeaderDigest,
    at: Timestamp,
) -> Result<()> {
    let key = crate::request::key(space, request);
    let mut timeline = tx
        .get::<RequestTimeline>(TIMELINE, &key)?
        .unwrap_or_default();
    timeline.linked(digest, at);
    tx.put(TIMELINE, &key, &timeline)?;
    changed(tx, space, request)
}

pub(crate) fn known(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<bool> {
    let key = crate::request::key(space, request);
    Ok(tx.exists(ACTIVE, &key)?
        || tx.exists(PARTIES, &key)? && crate::request::load(tx, space, request)?.is_some())
}

/// §6.7: an independent quote has no request. Bind its otherwise random ID to
/// the sealed body (which includes a fresh franking key). A recipient can check
/// this without exposing the target in the public header or trusting a flag.
pub(crate) fn independent_id(body: &rtk_proto::SealedBody) -> Result<RequestId> {
    let digest = rtk_crypto::sha256(&body.encode()?);
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(RequestId::from_bytes(id))
}

pub(crate) fn needs_authority(header: &PublicHeader, body: &rtk_proto::SealedBody) -> Result<bool> {
    if header.kind == Kind::Request || !burns_with_request(header) {
        return Ok(false);
    }
    if body.quote.is_some()
        && body.reply_to.is_some()
        && header.parent_request.is_none()
        && header.request_id == independent_id(body)?
    {
        return Ok(false);
    }
    Ok(body.quote.is_some()
        || !body.attachments.is_empty()
        || crate::outbox::carries_content(&body.payload)?)
}

pub(crate) fn burns_with_request(header: &PublicHeader) -> bool {
    waits(&header.burn_class.triggers)
}

/// Whether one of `triggers` waits for a request.
pub(crate) fn waits(triggers: &BurnClass) -> bool {
    triggers
        .triggers()
        .iter()
        .any(|trigger| waits_for_a_request(*trigger))
}

pub(crate) fn waits_for_a_request(trigger: BurnTrigger) -> bool {
    matches!(
        trigger,
        BurnTrigger::OnOperationalClose | BurnTrigger::OnDisputeClose
    )
}

/// What `class` asks of a message of `kind`. The operational close is what a result brings, so the
/// trigger for a request's inputs never applies to one, whether its sender, the space's default or
/// a source it was made from names it (§8.4).
pub(crate) fn applicable(kind: &Kind, mut class: HeaderBurnClass) -> HeaderBurnClass {
    if *kind == Kind::Result {
        class.triggers = without(&class, |t| t == BurnTrigger::OnOperationalClose);
    }
    class
}

/// `class` without the triggers that wait for a request: what a space's default asks of a message
/// that belongs to none.
pub(crate) fn without_request(mut class: HeaderBurnClass) -> HeaderBurnClass {
    class.triggers = without(&class, waits_for_a_request);
    class
}

fn without(class: &HeaderBurnClass, which: impl Fn(BurnTrigger) -> bool) -> BurnClass {
    BurnClass::new(
        class
            .triggers
            .triggers()
            .iter()
            .copied()
            .filter(|trigger| !which(*trigger)),
    )
}

fn dependent_key(space: SpaceId, request: RequestId, seq: Seq) -> Vec<u8> {
    let mut key = crate::request::key(space, request).to_vec();
    key.extend_from_slice(&seq.0.to_be_bytes());
    key
}

/// The lifecycle of a request changed: what burns with it is looked at once the item applied.
pub(crate) fn changed(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    tx.put(CHANGED, &crate::request::key(space, request), &())
}

/// Delete or hide what burns with the requests of `space` that changed since (§8.1, §8.4): a
/// closure deletes when it happens, not when somebody next reads.
pub(crate) fn settle(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    for (request, ()) in ctx.tx.scan::<()>(CHANGED, space.as_bytes())? {
        if waiting(ctx.tx, space, &request)? {
            continue;
        }
        ctx.tx.delete(CHANGED, &request)?;
        dependents(ctx, space, &request)?;
    }
    Ok(())
}

fn waiting(tx: &Tx<'_>, space: SpaceId, key: &[u8]) -> Result<bool> {
    let Some(hole) = crate::missed::hole(tx, space)? else {
        return Ok(false);
    };
    Ok(tx
        .get::<Seq>(PROVISIONAL, key)?
        .is_some_and(|stop| hole < stop))
}

fn dependents(ctx: &mut Ctx<'_>, space: SpaceId, prefix: &[u8]) -> Result<()> {
    for (key, ()) in ctx.tx.scan::<()>(DEPENDENT, prefix)? {
        let seq = key
            .last_chunk::<8>()
            .map(|seq| Seq(u64::from_be_bytes(*seq)))
            .ok_or_else(|| crate::store::corrupt("request dependent"))?;
        let Some(held) = crate::receive::message(ctx.tx, space, seq)? else {
            continue;
        };
        if held.status == MessageStatus::Burned {
            ctx.tx.delete(DEPENDENT, &key)?;
        } else if held.has_content() {
            crate::dispatch::retention_gate(ctx, held.reference()).map(drop)?;
        }
    }
    Ok(())
}

impl Endpoint {
    /// Delete what time alone makes due: the messages of requests that closed because an
    /// acceptance never came or a dispute window ended (§6.5), and those of burns that waited a
    /// day for the log. A driver calls this now and then.
    pub async fn settle_due_burns(&self) -> Result<()> {
        self.run_changed(|ctx| {
            crate::dispatch::settle_local(ctx)?;
            for record in crate::space::all(ctx.tx)? {
                let _ = crate::burn_sync::settle_overdue(ctx, record.space)?;
                dependents(ctx, record.space, record.space.as_bytes())?;
            }
            Ok(())
        })
        .await
    }
}

pub(crate) fn open_dispute(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<bool> {
    Ok(tx
        .get::<RequestTimeline>(TIMELINE, &crate::request::key(space, request))?
        .is_some_and(|timeline| timeline.open_dispute()))
}

/// When the operation of `request` closed, as far as the signed headers tell.
pub(crate) fn closed_at(
    tx: &Tx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<Timestamp>> {
    let timeline = tx
        .get::<RequestTimeline>(TIMELINE, &crate::request::key(space, request))?
        .unwrap_or_default();
    Ok(timeline.closes_at(BurnTrigger::OnOperationalClose)?)
}

/// When `trigger` fired for a message with `header`, if the request it belongs to closed by `now`.
pub(crate) fn fired_at(
    tx: &Tx<'_>,
    header: &PublicHeader,
    trigger: BurnTrigger,
    now: Timestamp,
) -> Result<Option<Timestamp>> {
    let request = header.subject_request();
    let key = crate::request::key(header.space, request);
    let timeline = tx
        .get::<RequestTimeline>(TIMELINE, &key)?
        .unwrap_or_default();
    // A member need not have seen the sealed appointment. Keep evidence
    // even when the objection could not change the local acceptance state.
    if trigger == BurnTrigger::OnDisputeClose && timeline.open_dispute() {
        return Ok(None);
    }
    let stated = timeline.closes_at(trigger)?.filter(|at| *at <= now);
    // This gate also covers a direct read, a timer and verification of a tombstone.
    if tx.exists(PROVISIONAL, &key)? && (stated.is_none() || waiting(tx, header.space, &key)?) {
        return Ok(None);
    }
    let Some(held) = crate::request::load(tx, header.space, request)? else {
        return Ok(stated);
    };
    let mut lifecycle = crate::request_lifecycle::ensure(tx, &held)?;
    Ok(match trigger {
        // A dead-lettered request burned its inputs even if it is redriven afterwards.
        BurnTrigger::OnOperationalClose => stated.or(lifecycle.closed_at().filter(|at| *at <= now)),
        _ => {
            lifecycle.tick(now.max(lifecycle.observed_at()))?;
            lifecycle.terminal().then_some(now)
        }
    })
}

/// The closure `tombstone` claims for `held`, with the statements that make it up, as this
/// endpoint's own log tells it. `None` when the log does not say the same.
pub(crate) fn closure(
    tx: &Tx<'_>,
    held: &MessageRecord,
    tombstone: &Tombstone,
) -> Result<Option<(RequestClosure, Vec<MessageRecord>)>> {
    let header = &held.header.statement;
    let request = header.subject_request();
    let Some(timeline) =
        tx.get::<RequestTimeline>(TIMELINE, &crate::request::key(header.space, request))?
    else {
        return Ok(None);
    };
    let classes = &header.burn_class.triggers;
    for trigger in [BurnTrigger::OnOperationalClose, BurnTrigger::OnDisputeClose] {
        if !classes.triggers().contains(&trigger) {
            continue;
        }
        let Some(mut closure) = timeline.closure(request, trigger, tombstone.time)? else {
            continue;
        };
        if closure.authorization() != tombstone.burn_authorization
            || fired_at(tx, header, trigger, tombstone.time)?.is_none()
        {
            continue;
        }
        // Only the independently confirmed snapshot can stand for a transition
        // from before this membership. A tombstone never fills its own gaps.
        let admitted =
            tx.get::<RequestTimeline>(ADMITTED, &crate::request::key(header.space, request))?;
        let mut statements = Vec::new();
        for digest in &closure.transitions {
            if let Some(at) = admitted.and_then(|timeline| timeline.transition_at(*digest)) {
                closure.authenticated.insert(*digest, at);
            }
            if closure.authenticated.contains_key(digest) {
                continue;
            }
            let Some(seq) =
                tx.get::<Seq>(STATEMENT, &statement_key(header.space, request, *digest))?
            else {
                return Ok(None);
            };
            match crate::receive::message(tx, header.space, seq)? {
                Some(statement) => statements.push(statement),
                None => return Ok(None),
            }
        }
        return Ok(Some((closure, statements)));
    }
    Ok(None)
}

/// Members compare the digest of this state after an admission, and a difference stops the space.
/// So a cancellation must reach the same children at whoever handed the state over and at whoever
/// got it, also when the parent fell out of the bounded handoff.
#[test]
fn a_cut_handoff_leaves_both_sides_the_same_cancellation_tree() {
    let db = |seed| {
        crate::store::Db::new(rtk_store::EndpointStore::in_memory().unwrap(), [seed; 32]).unwrap()
    };
    let (old, new) = (db(31), db(32));
    let space = SpaceId::from_bytes([1; 16]);
    let at = Timestamp::from_millis(1_000_000);
    let id = |n: u16| {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        RequestId::from_bytes(bytes)
    };
    // The child sorts first and the parent last, behind the 1024 the handoff takes.
    let (kid, parent) = (id(0), id(u16::MAX));
    let author = Author {
        device: rtk_types::DeviceId::from_bytes([2; 16]),
        principal: PrincipalId::from_bytes([3; 16]),
        may_claim: true,
    };
    let reaches = |tx: &Tx<'_>| -> Result<bool> {
        let key = crate::request::key(space, parent);
        Ok(tx.exists(PARTIES, &key)? && !tx.scan::<RequestId>(CHILD, &key)?.is_empty())
    };
    let handed = old
        .txn(|tx| {
            for request in (0..1100).map(id).chain([parent]) {
                let key = crate::request::key(space, request);
                tx.put(ACTIVE, &key, &())?;
                tx.put(PARTIES, &key, &RequestParties::new(author))?;
            }
            child(tx, space, parent, kid)?;
            epoch(tx, space, at)?;
            snapshot(tx, space)
        })
        .unwrap();
    assert!(handed.contains_key(&kid) && !handed.contains_key(&parent));
    let before = old.txn(|tx| reaches(tx)).unwrap();
    let after = new
        .txn(|tx| {
            install(tx, space, &handed)?;
            reaches(tx)
        })
        .unwrap();
    assert_eq!(
        before, after,
        "a cancellation of the parent closes the child at one side only"
    );
}
