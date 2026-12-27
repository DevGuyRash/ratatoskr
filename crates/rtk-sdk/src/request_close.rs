//! Burns that follow a request's closure (PRD §6.5, §8.4 `on-operational-close` and
//! `on-dispute-close`, §8.6).
//!
//! What this endpoint still shows is decided by the request's own lifecycle, which it derives from
//! the sealed statements. The sequencer sees only the state changes that signed headers claim, so
//! a tombstone is checked against those and signed force-close notices. Members with the
//! full request also require the local lifecycle to agree on dispute closure.
use rtk_proto::{HeaderBurnClass, PublicHeader, SignedAnnotation, SignedHeader, Tombstone};
use rtk_retention::integrity::RequestClosure;
use rtk_retention::request::{Author, RequestParties, RequestTimeline};
use rtk_types::{
    BurnClass, BurnTrigger, DeviceId, HeaderDigest, Kind, PrincipalId, RequestId, Seq, SpaceId,
    Timestamp,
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
    remaining: std::collections::BTreeSet<DeviceId>,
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

pub(crate) fn active(tx: &Tx<'_>, space: SpaceId, request: RequestId) -> Result<bool> {
    tx.exists(ACTIVE, &crate::request::key(space, request))
}

pub(crate) fn snapshot(tx: &Tx<'_>, space: SpaceId) -> Result<Snapshot> {
    let mut result = Snapshot::new();
    // Bound both the scan and its contribution to the Welcome. Missing facts
    // retain the normal dependency-missing refusal.
    let mut budget = 128 * 1024usize;
    for (key, ()) in tx.scan_after::<()>(ACTIVE, space.as_bytes(), None, 1024)? {
        let parties = tx.require(PARTIES, &key, "request parties")?;
        let request = RequestId::from_bytes(
            *key.last_chunk::<16>()
                .ok_or_else(|| crate::store::corrupt(PARTIES))?,
        );
        let timeline = tx
            .get::<RequestTimeline>(TIMELINE, &key)?
            .unwrap_or_default();
        let pending = Pending {
            parent: tx.get(PARENT, &key)?,
            parties,
            timeline,
            remaining: tx.get(REMAINING, &key)?.unwrap_or_default(),
        };
        let Some(left) = budget.checked_sub(16 + rtk_codec::to_vec(&pending)?.len()) else {
            break;
        };
        budget = left;
        result.insert(request, pending);
    }
    Ok(result)
}

pub(crate) fn install(tx: &Tx<'_>, space: SpaceId, snapshot: &Snapshot) -> Result<()> {
    rebuild(tx, space, snapshot)?;
    for (request, pending) in snapshot {
        let key = crate::request::key(space, *request);
        tx.put(PARTIES, &key, &pending.parties)?;
        tx.put(REMAINING, &key, &pending.remaining)?;
        tx.put(TIMELINE, &key, &pending.timeline)?;
        tx.put(ADMITTED, &key, &pending.timeline)?;
    }
    Ok(())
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
const REMAINING: &str = "request-remaining-workers";
const PARTIES: &str = "request-parties";
/// The messages that burn with a request, by request and position.
const DEPENDENT: &str = "request-dependent";
/// The requests whose state changed since [`settle`] looked at them.
const CHANGED: &str = "request-changed";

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
    retired_transition: bool,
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
        if let Some(parent) = statement.parent_request
            && active(ctx.tx, space, parent)?
        {
            child(ctx.tx, space, parent, request)?;
        }
        ctx.tx.put(PARTIES, &key, &RequestParties::new(author))?;
        let members = crate::space::shown_roster(ctx, space)?;
        let pool = rtk_delivery::ClaimCoordinator::pool(
            &statement.audience,
            members.into_iter().map(|m| (m.device, m.principal)),
            |principal| policy.holds_at(principal, "claim", at),
        );
        ctx.tx.put(REMAINING, &key, &pool)?;
    }
    let (Some(change), Some(mut parties)) = (statement.claimed_state_change, parties) else {
        return Ok(());
    };
    if change.is_claim()
        && let Some(holder) = parties.holder()
        && !stands(ctx, space, holder)?
    {
        parties.release();
    }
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
        tracing::warn!(target: "rtk_sdk", %space, position = annotated.seq.0, "a change of a request by somebody who may not make it counts for nothing");
        return Ok(());
    }
    if sender == parties.requester()
        && active(ctx.tx, space, request)?
        && matches!(
            change,
            rtk_proto::StateChange::Cancel | rtk_proto::StateChange::CancelDescendants
        )
    {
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
                if let Some(party) = ctx.tx.get::<RequestParties>(PARTIES, &child)?
                    && party.holder().is_none()
                {
                    force(ctx.tx, space, id, annotated.header_digest, at)?;
                }
            }
        }
    }
    // On catch-up the claim and renewals can already be tombstones (§6.9).
    // Only project a transition that passed the same signer, authority, lease
    // and generation checks as the closure evidence. Never recreate the note.
    if retired_transition
        && policy.posts(sender, &statement.kind, statement.thread, at)
        && crate::space::roster(ctx, space)?
            .iter()
            .any(|member| member.device == author.device && member.principal == sender)
    {
        if statement.kind == Kind::Progress {
            crate::request::apply_claim(ctx.tx, statement, sender, at)?;
        }
    }
    ctx.tx.put(PARTIES, &key, &parties)?;
    let before = ctx
        .tx
        .get::<RequestTimeline>(TIMELINE, &key)?
        .unwrap_or_default();
    let mut timeline = before;
    if change == rtk_proto::StateChange::Decline {
        // Header evidence survives erasure of the progress body and offline catch-up.
        // An unsigned refusal before claiming is not a holder releasing a fence.
        let Some(mut remaining) = ctx
            .tx
            .get::<std::collections::BTreeSet<DeviceId>>(REMAINING, &key)?
        else {
            return Ok(());
        };
        if !remaining.remove(&author.device) {
            return Ok(());
        }
        ctx.tx.put(REMAINING, &key, &remaining)?;
        if !remaining.is_empty() {
            let roster = crate::space::shown_roster(ctx, space)?;
            if roster.is_empty() {
                return Ok(());
            }
            for member in roster {
                if remaining.contains(&member.device)
                    && policy.holds_at(member.principal, "claim", at)
                    && still_eligible(ctx, &member, at)?
                {
                    return Ok(());
                }
            }
        }
        timeline.exhausted(annotated.header_digest, at);
        crate::request::exhausted(ctx, statement, at)?;
    } else {
        timeline.record(change, annotated.header_digest, at);
    }
    if crate::receive::message(ctx.tx, space, annotated.seq)?.is_some_and(|item| {
        matches!(
            item.status,
            MessageStatus::Burned | MessageStatus::Withheld | MessageStatus::NotAddressed
        )
    }) {
        crate::request_lifecycle::follow(ctx, statement, change, sender, at)?;
    }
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

/// Judge the pool at the signed decline, even on later catch-up. Missing facts
/// cannot establish that another worker lost eligibility.
fn still_eligible(
    ctx: &Ctx<'_>,
    member: &rtk_proto::DeviceCertificate,
    at: Timestamp,
) -> Result<bool> {
    let Some(facts) = crate::facts::load(ctx.tx, member.principal)? else {
        return Ok(true);
    };
    let set = crate::receive::verdict(facts.device_set_naming(
        ctx.tx,
        at,
        &ctx.inner.trust,
        member,
        None,
    ))?;
    Ok(set
        .as_ref()
        .ok()
        .and_then(|set| set.device(member.device))
        .is_none_or(|device| device.is_active()))
}

/// Whether the holder of a claim is still an active member device.
fn stands(ctx: &mut Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<bool> {
    if !crate::space::roster(ctx, space)?
        .iter()
        .any(|member| member.device == device)
    {
        return Ok(false);
    }
    let Some(principal) = crate::facts::principal_of(ctx.tx, device)? else {
        return Ok(true);
    };
    Ok(crate::receive::verdict(crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        principal,
        device,
    ))?
    .is_ok())
}

/// The caller has verified the notice's sequencer signature and payload binding.
pub(crate) fn force(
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
        ctx.tx.delete(CHANGED, &request)?;
        dependents(ctx, space, &request)?;
    }
    Ok(())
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
                let _ = crate::burn_sync::settle(ctx, record.space)?;
                dependents(ctx, record.space, record.space.as_bytes())?;
            }
            Ok(())
        })
        .await
    }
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
    let timeline = tx
        .get::<RequestTimeline>(TIMELINE, &crate::request::key(header.space, request))?
        .unwrap_or_default();
    let stated = timeline.closes_at(trigger)?.filter(|at| *at <= now);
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
        device: DeviceId::from_bytes([2; 16]),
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
