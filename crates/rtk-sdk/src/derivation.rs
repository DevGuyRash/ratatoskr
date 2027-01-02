//! Managed cross-posts and separately keyed projections (§6.6, §7.9, §8.8, §12.9).
//! The adapter runs through EffectRunner: approval consumption and a disclosure intent are
//! durably journaled before an idempotent destination outbox write can expose any content.
use crate::endpoint::Ctx;
use crate::store::seq_key;
use crate::{
    BrokerClient, CallResult, Compose, Disclosure, EffectPermit, Endpoint, ExternalDeclaration,
    ExternalResponse, ExternalSystem, LookupAnswer, OutboxId, Result, SdkError,
};
pub use rtk_delivery::{DerivedContent, ExportSelection, ProjectionManifest};
use rtk_env::log::{Step, note};
use rtk_proto::{
    ControlPayload, ControllerStatementBody, DerivativePolicy, DerivativeValue, DisclosedObject,
    DisclosurePath, ExternalPayload, HeaderBurnClass, Payload, RecipientClass, SealedBody, Signed,
    SignedControllerStatement,
};
use rtk_types::{
    DurationMs, HasOutcome, MessageRef, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const CONSENT_CONTROL: &str = "rtk-sdk.derivative-consent";
/// A signed exception for one message, readable only in its space.
pub(crate) const RELAX_CONTROL: &str = "rtk-sdk.derivative-relax";
/// A signed decision that opens more than the unconfirmed baseline.
pub(crate) const WIDENING_CONTROL: &str = "rtk-sdk.derivative-widening";
pub(crate) const CONSENT: &str = "derivative-consent";
/// The generation of the widening this endpoint last queued for its own principal in a space.
const WIDENING_QUEUED: &str = "derivative-widening-queued";
/// The bridge attachments this endpoint last added to its own principal's projection in a space.
const OPT_INS_QUEUED: &str = "derivative-opt-ins-queued";
/// The projection this endpoint last queued for its own principal in a space, before it is
/// sequenced and applied as `CONSENT`.
const CONSENT_QUEUED: &str = "derivative-consent-queued";
/// What this endpoint knows its own principal to have refused in a space ([`Refusals`]).
const REFUSALS: &str = "derivative-refusals";
/// The outbox ID of the projection last queued for the own principal, if [`say_again`] queued it.
const SAID_AGAIN: &str = "derivative-retry-id";
/// The highest generation of an author that was refused while nothing of theirs was held, by space and
/// author. It permits nothing and nobody is shown it: only a later generation counts as their first
/// decision (§12.9 "Rollback").
const RETURN_FLOOR: &str = "derivative-return-floor";
const FLOORS: &str = "derivative-floors";
const EXPORTED: &str = "derived-effect";
const SOURCE: &str = "derived-source";
/// The waiting texts that were made of a message, by that message.
const TEXT_SOURCE: &str = "waiting-text-source";
const COPIES: &str = "derived-copies";
const UNCONFIRMED: &str = "projection-end-unconfirmed";
const VERIFIED: &str = "projection-burn-proof";
const ORDER: &str = "projection-check-order";
const LAST: &str = "projection-check-time";
const CHECKED: &str = "projection-source-checked";
type Watch = (ProjectionCopy, rtk_proto::ProjectionBinding);
const WATCH: &str = "projection-burn-watch";
const POLL: &str = "projection-burn-cursor";
type BurnRetry = (Timestamp, u8, Option<Timestamp>);
const BURN_ORDER: &str = "derived-copy-burn-order";
const BURN_RETRY: &str = "derived-copy-burn-retry";
const BURNS: &str = "derived-copy-burns";
/// A copy or its provenance arriving after a verified source burn, until the end of this item.
const LATE: &str = "late-copy-burn";
const MANIFEST: &str = "projection-manifest";
const SEPARATE_EXPORT: &str = "approved-separate-export";
/// The control that tells the members of a transparent space where a copy in it came from: the
/// signed statement the copy itself only gives without its source. Controls stay sealed there.
pub(crate) const PROVENANCE_CONTROL: &str = "rtk-sdk.copy-provenance";
/// The full statement of a copy this device is about to send without its source, by the digest of
/// what it sends. It ends with the draft.
const PROVENANCE: &str = "copy-provenance";
/// Queued messages that wait for their files to be uploaded: copies in a new space (§6.6), and
/// what was sent while the server could not be reached (§5.1).
pub(crate) const HELD_FILES: &str = "fork-attachments-pending";
/// How often such an upload failed, and when it is tried again.
pub(crate) const COPY_RETRY: &str = "fork-copy-retry";

pub(crate) fn held_files_key(space: SpaceId, id: OutboxId) -> Vec<u8> {
    [space.as_bytes().as_slice(), id.0.as_slice()].concat()
}

/// Retained source and destination references. Content-derived provenance is deliberately
/// absent; it is available through `projection_manifest` only while the copy is readable.
/// References survive the burn of the copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionCopy {
    pub message: MessageRef,
    pub sources: Vec<MessageRef>,
}

/// The latest projection of `me` in `space` this endpoint knows: the one it last queued when
/// that is newer than the last one applied. Each publication takes the next generation after it,
/// so a second publication before the first is sequenced does not repeat a generation, which
/// every member, this one included, refuses as a regression (§12.9). One that waits and is wider
/// than what was applied meanwhile, without being a signed widening of it, or names a bridge that is
/// not in it any more, was withdrawn from another device and counts no more.
pub(crate) fn latest_own_projection(
    ctx: &Ctx<'_>,
    space: SpaceId,
    me: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    latest_after(ctx, space, me, recorded_projection(ctx.tx, space, me)?)
}

/// What the next publication of `me` in `space` follows: as [`latest_own_projection`], but after what
/// they published last ([`last_published`]) and not after what this device could confirm of it. Otherwise
/// one that has not read their controllers would take a signed widening back from everybody.
pub(crate) fn latest_to_follow(
    ctx: &Ctx<'_>,
    space: SpaceId,
    me: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    latest_after(ctx, space, me, last_published(ctx, space, me)?)
}

fn latest_after(
    ctx: &Ctx<'_>,
    space: SpaceId,
    me: PrincipalId,
    applied: Option<rtk_policy::ConsentProjection>,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    let key = rtk_codec::to_vec(&(space, me))?;
    let queued: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT_QUEUED, &key)?;
    let floor = floor(ctx, space, me)?;
    // Under a refused generation it opens nothing any more. A no in it stands for its author until it is
    // published again above that one.
    let queued = queued.and_then(|mut queued| {
        if queued.cg > floor {
            return Some(queued);
        }
        withdraw_grants(&mut queued);
        (breadth(queued.value) < breadth(DerivativeValue::default())).then_some(queued)
    });
    let widening: Option<u64> = ctx.tx.get(WIDENING_QUEUED, &key)?;
    let latest = match (applied, queued) {
        (Some(applied), Some(queued))
            if queued.cg > applied.cg
                && (!widens(&queued, &applied)
                    || default_only(ctx, &applied)?
                    || widening == Some(queued.cg))
                && !restores(ctx, &queued, &applied)? =>
        {
            Some(queued)
        }
        (applied, queued) => applied.or(queued),
    };
    protected(ctx, space, me, latest)
}

/// The generation of what `me` publishes in `space` after `latest`, the one it follows if there is any.
pub(crate) fn next_generation(
    ctx: &Ctx<'_>,
    space: SpaceId,
    me: PrincipalId,
    latest: Option<&rtk_policy::ConsentProjection>,
) -> Result<u64> {
    latest
        .map_or(0, |latest| latest.cg)
        .max(floor(ctx, space, me)?)
        .max(
            ctx.tx
                .get::<(u64, DerivativeValue)>(RETURN_FLOOR, &floor_key(space, me))?
                .map_or(0, |p| p.0),
        )
        .checked_add(1)
        .ok_or(SdkError::Outcome(Outcome::Malformed))
}

fn floor_key(space: SpaceId, author: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), author.as_bytes()].concat()
}

fn floor(ctx: &Ctx<'_>, space: SpaceId, author: PrincipalId) -> Result<u64> {
    let floor = ctx.tx.get(FLOORS, &floor_key(space, author))?;
    Ok(floor.unwrap_or_default())
}

/// The refused generations in `space` of everybody who published nothing that counts.
pub(crate) fn floors(ctx: &Ctx<'_>, space: SpaceId) -> Result<BTreeMap<PrincipalId, u64>> {
    ctx.tx
        .scan::<u64>(FLOORS, space.as_bytes())?
        .into_iter()
        .map(|(key, floor)| {
            let author: [u8; 16] = crate::store::exact(&key[16..], "derivative floor key")?;
            Ok((PrincipalId::from_bytes(author), floor))
        })
        .collect()
}

/// Hold `floors` in `space` and no other.
pub(crate) fn restore_floors(
    ctx: &Ctx<'_>,
    space: SpaceId,
    floors: &BTreeMap<PrincipalId, u64>,
) -> Result<()> {
    ctx.tx.delete_prefix(FLOORS, space.as_bytes())?;
    for (author, floor) in floors {
        ctx.tx.put(FLOORS, &floor_key(space, *author), floor)?;
    }
    Ok(())
}

/// Take over everybody's decisions `published` and the refused generations `floors` from a member that says
/// what it `lacks`, in place of what this device holds.
///
/// Whatever an author publishes takes its generation for everybody who reads it, whether or not it counts.
/// So nothing goes back behind what this device knew: whoever hands over less has read less. Under one
/// generation, or where a decision held here was never one for the others, somebody lacks something of
/// that author. That is this device if it knows of such a gap, and unless the other one names something
/// of that author that this device has read. What other people sent explains nothing.
///
/// Whoever is refused with `policy-input-stale` cannot tell whether the other one lies or is behind. It
/// asks again: another member, or the same one once that caught up. Where everybody left is behind, what
/// the author publishes next settles it.
///
/// What this principal took back and the members do not hold is said again after that ([`say_again`]).
pub(crate) fn take_over(
    ctx: &Ctx<'_>,
    space: SpaceId,
    published: &BTreeMap<PrincipalId, Proof>,
    floors: &BTreeMap<PrincipalId, u64>,
    lacks: &crate::missed::Missed,
    confirmed_return: bool,
) -> Result<()> {
    let malformed = |(author, proof): (&PrincipalId, &Proof)| {
        let decision = &proof.narrow;
        (decision.space, decision.principal) != (space, *author)
            || decision.cg == 0
            || !dated(ctx, decision)
            || floors.contains_key(author)
    };
    if published.iter().any(malformed) || floors.values().any(|floor| *floor == 0) {
        return Err(Outcome::HeaderMismatch.into());
    }
    let generation = |author: &PrincipalId| {
        let decided = published.get(author).map(|proof| proof.narrow.cg);
        decided.or(floors.get(author).copied()).unwrap_or(0)
    };
    let explained = |author: PrincipalId| -> Result<bool> {
        Ok(crate::missed::lacks_some_of(ctx.tx, space, author)?
            && !lacks.names_read(ctx.tx, space, author)?)
    };
    // An explicit return can adopt the common state without using an
    // older publication. Keep the local restriction outside the shared digest.
    let protect = |author: PrincipalId, known: u64, limit: DerivativeValue| -> Result<()> {
        if !confirmed_return {
            return Err(Outcome::PolicyInputStale.into());
        }
        let key = floor_key(space, author);
        let (cg, bound) = ctx
            .tx
            .get::<(u64, DerivativeValue)>(RETURN_FLOOR, &key)?
            .unwrap_or((0, limit));
        ctx.tx
            .put(RETURN_FLOOR, &key, &(cg.max(known), bound.min(limit)))?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Consent,
            "confirmed return retained a local floor against stale consent",
            space,
            author,
            generation = known
        );
        Ok(())
    };
    for (author, known) in projections(ctx, space)? {
        let now = published.get(&author);
        if now == Some(&known) || now.is_some_and(|now| now.narrow.cg > known.narrow.cg) {
            continue;
        }
        if generation(&author) < known.narrow.cg || !explained(author)? {
            protect(
                author,
                known.narrow.cg,
                known.narrow.value.min(DerivativeValue::WithinSpace),
            )?;
        }
    }
    for (author, known) in self::floors(ctx, space)? {
        let now = generation(&author);
        let same = now == known && (!published.contains_key(&author) || explained(author)?);
        if now <= known && !same {
            protect(author, known, DerivativeValue::WithinSpace)?;
        }
    }
    restore(ctx, space, published)?;
    restore_floors(ctx, space, floors)
}

/// What this endpoint has read or queued of its own principal's word on derivatives in a space, by the
/// generation each was published under, whatever became of it. Everybody holds the [`Proof`] alike, and in
/// that a later publication raises the generation of a no. This is this device's own knowledge, so it
/// decides only what the device publishes ([`say_again`]). It keeps the highest generations, so nothing
/// changes where a part of the log is judged again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Refusals {
    /// The last `deny`, and the last word that allowed no more than `within-space`.
    deny: u64,
    within: u64,
    /// The last confirmed decision of the controllers that opened as much as `within-space`, and `allow`.
    opened_within: u64,
    opened_allow: u64,
    /// Bridges that lost the permission while something of this principal's was missing. Otherwise the
    /// members hold that too, and whatever names the bridge again came later.
    bridges: BTreeMap<rtk_types::RegistrationId, u64>,
    /// What the person last decided on this device. Another decision that repeats the one before it may be a
    /// copy that a device made by itself, for a bridge.
    asked: u64,
    /// As `bridges`, for a permission lost in one thread.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    threads: BTreeMap<(ThreadId, rtk_types::RegistrationId), u64>,
}

/// The generation of a no that was never published: nothing is known to have opened it.
const UNPUBLISHED: u64 = u64::MAX;

impl Refusals {
    fn of(ctx: &Ctx<'_>, space: SpaceId) -> Result<Self> {
        let held = ctx.tx.get(REFUSALS, space.as_bytes())?;
        Ok(held.unwrap_or_default())
    }

    /// Zero means no refusal. Keep the unpublished mark until there is a generation to date it by.
    fn date_unpublished(&mut self, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        let mut changed = false;
        for cg in [&mut self.deny, &mut self.within]
            .into_iter()
            .chain(self.bridges.values_mut())
            .chain(self.threads.values_mut())
        {
            if *cg == UNPUBLISHED {
                *cg = generation;
                changed = true;
            }
        }
        changed
    }

    /// Remember what `next` takes back under the generation `cg`, where its author had published `before`.
    fn refuse(
        &mut self,
        next: &rtk_policy::ConsentProjection,
        cg: u64,
        before: Option<&rtk_policy::ConsentProjection>,
        bridges: bool,
    ) {
        let copied = self.asked != next.cg
            && before.is_some_and(|before| {
                before.value == next.value && (next.names_a_bridge() || before.names_a_bridge())
            });
        match next.value {
            _ if copied => {}
            DerivativeValue::Deny => self.deny = self.deny.max(cg),
            DerivativeValue::WithinSpace => self.within = self.within.max(cg),
            DerivativeValue::Allow => {}
        }
        let Some(before) = before.filter(|_| bridges) else {
            return;
        };
        for scope in before.bridge_scopes().chain(next.bridge_scopes()) {
            for bridge in before.bridges_in(scope).difference(next.bridges_in(scope)) {
                let refused = match scope {
                    None => self.bridges.entry(*bridge).or_default(),
                    Some(thread) => self.threads.entry((thread, *bridge)).or_default(),
                };
                *refused = cg.max(*refused);
            }
        }
    }

    /// What of `held`, which the members hold of this principal, was refused and not opened since: the
    /// most that may stay, or nothing if all of it may.
    ///
    /// The controllers opened something later if their decision has the higher generation. While this
    /// device cannot confirm that decision, a no is lost only if it is not even heard without it.
    fn lost(&self, ctx: &Ctx<'_>, held: &Proof) -> Result<Option<rtk_policy::ConsentProjection>> {
        let mut left = held.widest().clone();
        for (limit, refused, opened) in [
            (
                DerivativeValue::WithinSpace,
                self.within.max(self.deny),
                self.opened_allow,
            ),
            (DerivativeValue::Deny, self.deny, self.opened_within),
        ] {
            let mut opened = opened > refused;
            let mut without = held.narrow.value;
            for Wider { held, by } in &held.wider {
                if by.projection.cg <= refused {
                    without = held.value;
                } else if breadth(by.projection.value) > breadth(limit) {
                    opened |= confirmed(ctx, by)?;
                }
            }
            if refused > 0 && !opened && breadth(without) > breadth(limit) {
                left.value = limit;
            }
        }
        let named = left.clone();
        let threads = named.bridge_threads.keys().copied();
        let threads = threads.chain(self.threads.keys().map(|(thread, _)| *thread));
        left.name_bridges(threads, |scope| {
            let open = |bridge: &rtk_types::RegistrationId| {
                !self.bridges.contains_key(bridge)
                    && scope.is_none_or(|thread| !self.threads.contains_key(&(thread, *bridge)))
            };
            let named = named.bridges_in(scope).iter().copied();
            named.filter(open).collect()
        });
        Ok(takes_back(&left, held.widest()).then_some(left))
    }
}

/// Remember what `next`, which this device just judged, says if it is of its own principal, who had
/// published `before` until then. It either `counts`, or was refused; then its header `says` whether it
/// takes something back all the same.
fn remember(
    ctx: &Ctx<'_>,
    before: Option<&rtk_policy::ConsentProjection>,
    next: &rtk_policy::ConsentProjection,
    widening: Option<&Widening>,
    (counts, says): (bool, bool),
) -> Result<()> {
    if next.principal != ctx.principal()? {
        return Ok(());
    }
    let known = Refusals::of(ctx, next.space)?;
    let mut now = known.clone();
    if counts && before.is_none() {
        now.date_unpublished(next.cg);
    }
    let lacks = crate::missed::lacks_some_of(ctx.tx, next.space, next.principal)?;
    if says && widening.is_none_or(|widening| widening.takes_back) {
        now.refuse(next, next.cg, before, lacks);
    }
    if let Some(widening) = widening
        && names(&widening.decision, next)
        && confirmed(ctx, widening)?
    {
        if next.value != DerivativeValue::Deny {
            now.opened_within = now.opened_within.max(next.cg);
        }
        if next.value == DerivativeValue::Allow {
            now.opened_allow = now.opened_allow.max(next.cg);
        }
    }
    if counts && !lacks {
        // Nothing is missing, so a bridge that this adds was given the permission after it lost it, and one
        // that it leaves out has lost it for everybody.
        let repairing = ctx.repairing.get();
        let stands = |scope: Option<ThreadId>, bridge: &rtk_types::RegistrationId, refused: u64| {
            let named = before.is_some_and(|before| before.bridges_in(scope).contains(bridge));
            if next.bridges_in(scope).contains(bridge) {
                named || refused >= next.cg
            } else {
                repairing
            }
        };
        now.bridges
            .retain(|bridge, refused| stands(None, bridge, *refused));
        now.threads
            .retain(|(thread, bridge), refused| stands(Some(*thread), bridge, *refused));
    }
    if now != known {
        ctx.tx.put(REFUSALS, next.space.as_bytes(), &now)?;
    }
    Ok(())
}

/// The queued `payload` for `space` will not be sent any more, because the device left the space's group.
/// If its author took something back with it, that is said when the device is let in again
/// ([`say_again`]). What was queued only for that is not remembered as a new no.
pub(crate) fn given_up(
    ctx: &Ctx<'_>,
    space: SpaceId,
    id: OutboxId,
    payload: &Payload,
) -> Result<()> {
    let Payload::Control(ControlPayload::Domain { name, body }) = payload else {
        return Ok(());
    };
    if !matches!(name.as_str(), CONSENT_CONTROL | WIDENING_CONTROL) {
        return Ok(());
    }
    let Ok((queued, widening)) = publication(name, body) else {
        return Ok(());
    };
    if (queued.principal, queued.space) != (ctx.principal()?, space) {
        return Ok(());
    }
    let scope = intent(name, body);
    if let Some(Intent::Bridges(edit)) = &scope {
        let mut known = Refusals::of(ctx, space)?;
        for bridge in &edit.removed {
            known.bridges.insert(*bridge, UNPUBLISHED);
        }
        for (thread, (_, removed)) in &edit.threads {
            for bridge in removed {
                known.threads.insert((*thread, *bridge), UNPUBLISHED);
            }
        }
        ctx.tx.put(REFUSALS, space.as_bytes(), &known)?;
    }
    let refuses = widening.is_none_or(|widening| widening.takes_back) && scope.is_none();
    if refuses && !repeats(ctx, space, id)? {
        let before = last_published(ctx, space, queued.principal)?;
        let mut known = Refusals::of(ctx, space)?;
        known.refuse(&queued, UNPUBLISHED, before.as_ref(), true);
        ctx.tx.put(REFUSALS, space.as_bytes(), &known)?;
    }
    forget_queued(ctx, space, queued.principal, queued.cg)
}

/// A retry is identified by the send itself. Another device may have used the same generation.
fn repeats(ctx: &Ctx<'_>, space: SpaceId, id: OutboxId) -> Result<bool> {
    Ok(ctx.tx.get::<OutboxId>(SAID_AGAIN, space.as_bytes())? == Some(id))
}

fn received_retry(ctx: &Ctx<'_>, header: &rtk_proto::SignedHeader) -> Result<bool> {
    let h = &header.statement;
    Ok(
        h.sender_device == ctx.inner.device
            && repeats(ctx, h.space, OutboxId(h.idempotency_key.0))?,
    )
}

/// A retry falls away if the members already hold the refusal or a later opening.
fn needless(ctx: &Ctx<'_>, space: SpaceId, id: OutboxId) -> Result<bool> {
    Ok(repeats(ctx, space, id)? && lost(ctx, space)?.is_none())
}

/// The projection queued for `me` under the generation `cg` does not leave: it says nothing of them any more.
fn forget_queued(ctx: &Ctx<'_>, space: SpaceId, me: PrincipalId, cg: u64) -> Result<()> {
    let key = rtk_codec::to_vec(&(space, me))?;
    let queued: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT_QUEUED, &key)?;
    if queued.is_some_and(|queued| queued.cg == cg) {
        for of in [CONSENT_QUEUED, WIDENING_QUEUED, OPT_INS_QUEUED] {
            ctx.tx.delete(of, &key)?;
        }
    }
    Ok(())
}

/// What this principal refused in `space` and the members do not hold, as [`Refusals::lost`] says it.
fn lost(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<rtk_policy::ConsentProjection>> {
    let me = ctx.principal()?;
    let held = match recorded_projection(ctx.tx, space, me)? {
        Some(held) => snapshot(ctx, held)?,
        // Of an author who published nothing that counts, the default holds.
        None => Proof {
            narrow: rtk_policy::ConsentProjection {
                principal: me,
                space,
                cg: floor(ctx, space, me)?,
                value: DerivativeValue::default(),
                bridge_attachments: BTreeSet::new(),
                published_at: ctx.now,
                bridge_threads: BTreeMap::new(),
            },
            wider: Vec::new(),
            default_only: false,
        },
    };
    Refusals::of(ctx, space)?.lost(ctx, &held)
}

const RESTORED: &str = "restored-copy-generation";

/// A backup supplies no authority. Only the current space log determines
/// the next generation and the upper bound on what may be re-published.
pub(crate) fn restored(ctx: &mut Ctx<'_>, space: SpaceId, generation: u64) -> Result<()> {
    ctx.tx.put(RESTORED, space.as_bytes(), &generation)?;
    if crate::space::find(ctx.tx, space)?.is_some_and(|r| r.is_operational()) {
        republish_restored(ctx, space)?;
    }
    Ok(())
}

pub(crate) fn republish_restored(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let Some(saved) = ctx.tx.get::<u64>(RESTORED, space.as_bytes())? else {
        return Ok(());
    };
    let me = ctx.principal()?;
    // A lost refusal already queued by say_again is stricter and takes priority.
    if let Some(mut next) = renewable_projection(ctx, space, me)?
        && next.cg > saved
    {
        let record = crate::space::load(ctx.tx, space)?;
        let cg = next_generation(ctx, space, me, Some(&next))?;
        withdraw_grants(&mut next);
        if !crate::consent::decide(
            ctx,
            rtk_proto::ConsentAction::Derivatives,
            &record,
            me,
            None,
        )?
        .is_allow()
        {
            next.value = DerivativeValue::Deny;
        }
        next.cg = cg;
        next.published_at = ctx.now;
        queue_projection(ctx, record.main_thread, &next)?;
    }
    ctx.tx.delete(RESTORED, space.as_bytes())
}

/// The state of `space` was just taken over or repaired, or a publication of this principal was refused
/// there. Publish again what they refused if the members do not hold it (§12.9). Where this device cannot
/// tell whether the no or an opening came first, the no counts. Its log says that it was said again, or why
/// it could not be, and what was taken over stands. Returns whether something is on its way.
pub(crate) fn say_again(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<bool> {
    let me = ctx.principal()?;
    let mut waits = false;
    if let Some(mut next) = lost(ctx, space)? {
        let latest = latest_to_follow(ctx, space, me)?;
        waits = (latest.as_ref())
            .is_some_and(|latest| latest.cg > next.cg && !takes_back(&next, latest));
        if !waits {
            let after = next.cg;
            next.cg = next_generation(ctx, space, me, latest.as_ref())?;
            next.published_at = ctx.now;
            if !crate::consent::usable(ctx)? {
                withdraw_grants(&mut next);
            }
            let thread = crate::space::load(ctx.tx, space)?.main_thread;
            let queued = queue_update(ctx, thread, &next, Intent::Repeat { after });
            match crate::receive::verdict(queued)? {
                Ok(id) => {
                    waits = true;
                    ctx.tx.put(SAID_AGAIN, space.as_bytes(), &id)?;
                    note!(
                        Warn,
                        Step::Consent,
                        "a withdrawal of consent had not reached the members and is published again",
                        space,
                        generation = next.cg
                    );
                }
                Err(outcome) => {
                    note!(
                        Warn,
                        Step::Consent,
                        "a lost withdrawal of consent was not published again",
                        space,
                        generation = next.cg,
                        outcome
                    );
                }
            }
        }
    }
    // From here on a no that was never published counts as said under what the members hold now.
    let mut known = Refusals::of(ctx, space)?;
    let held = last_published(ctx, space, me)?;
    let now = held.map_or(floor(ctx, space, me)?, |held| held.cg);
    if known.date_unpublished(now) {
        ctx.tx.put(REFUSALS, space.as_bytes(), &known)?;
    }
    Ok(waits)
}

/// The projection of `me` that may be published again because it grows old: the last published one, and
/// only while no other of this device waits. The renewal then has the generation right after what
/// it renews, so it is refused wherever another device's decision was sequenced in between. A
/// renewal of one that waits would skip that generation and undo the other's withdrawal.
pub(crate) fn renewable_projection(
    ctx: &Ctx<'_>,
    space: SpaceId,
    me: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    let last = effective(ctx, last_published(ctx, space, me)?)?;
    if latest_to_follow(ctx, space, me)? != last {
        return Ok(None);
    }
    Ok(last)
}

/// The widest decision about derivatives of this principal's messages that its operator lets count.
fn ceiling(ctx: &Ctx<'_>) -> Result<DerivativeValue> {
    Ok(crate::ops::consent_config(ctx.tx)?
        .1
        .map_or(DerivativeValue::Allow, |policy| policy.derivative_ceiling()))
}

/// The filtered local view has already lost these permissions, because the consent mechanism was
/// withdrawn or the operator allows less. Publish against the unfiltered log or other members could
/// still use them.
pub(crate) fn publish_withdrawal(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
) -> Result<Option<OutboxId>> {
    let space = record.space;
    let me = ctx.principal()?;
    let key = rtk_codec::to_vec(&(space, me))?;
    let held = last_published(ctx, space, me)?;
    let queued = ctx
        .tx
        .get::<rtk_policy::ConsentProjection>(CONSENT_QUEUED, &key)?;
    // Of an author who published nothing, the default holds.
    let last = held.iter().chain(&queued).max_by_key(|p| p.cg).cloned();
    let last = last.unwrap_or(rtk_policy::ConsentProjection {
        principal: me,
        space,
        cg: floor(ctx, space, me)?,
        value: DerivativeValue::default(),
        bridge_attachments: BTreeSet::new(),
        published_at: ctx.now,
        bridge_threads: BTreeMap::new(),
    });
    let mut next = last.clone();
    limit(ctx, &mut next)?;
    if next == last {
        return Ok(None);
    }
    if let Some(held) = &held {
        next.value = next.value.min(held.value);
    }
    next.cg = next_generation(ctx, space, me, Some(&last))?;
    next.published_at = ctx.now;
    let id = queue_projection(ctx, record.main_thread, &next)?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Consent,
        "published removal of grants that no longer count",
        space,
        generation = next.cg
    );
    Ok(Some(id))
}

/// Whether `next` is wider than the decision `held` of the same author. No device can publish that
/// by itself (§12.9): either their controllers signed it, or its device had not read `held`.
fn default_only(ctx: &Ctx<'_>, projection: &rtk_policy::ConsentProjection) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<Proof>(PROOFS, &proof_key(projection.principal, projection.space))?
        .is_some_and(|proof| proof.default_only && proof.narrow.cg == projection.cg))
}

fn widens(next: &rtk_policy::ConsentProjection, held: &rtk_policy::ConsentProjection) -> bool {
    breadth(next.value) > breadth(held.value)
}

/// The bridge attachments added to a projection, and what it can follow: the projection applied then,
/// and those of this device that waited before it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OptIns {
    attachments: BTreeSet<rtk_types::RegistrationId>,
    after: Vec<rtk_policy::ConsentProjection>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    threads: BTreeMap<ThreadId, BTreeSet<rtk_types::RegistrationId>>,
}

/// Whether `next`, a projection of this endpoint's principal, names a bridge attachment that `held`
/// does not, without having been added to it. It was copied from a decision that another device
/// withdrew, and only the author's manifest opts in again ([`Endpoint::sync_bridge_consent`]).
fn restores(
    ctx: &Ctx<'_>,
    next: &rtk_policy::ConsentProjection,
    held: &rtk_policy::ConsentProjection,
) -> Result<bool> {
    if next.names_no_bridge_beyond(held) {
        return Ok(false);
    }
    let key = rtk_codec::to_vec(&(next.space, next.principal))?;
    let added: Option<OptIns> = ctx.tx.get(OPT_INS_QUEUED, &key)?;
    Ok(!added.is_some_and(|added| {
        added.after.contains(held)
            && next.names_no_bridge_beyond(&rtk_policy::ConsentProjection {
                bridge_attachments: added.attachments,
                bridge_threads: added.threads,
                ..held.clone()
            })
    }))
}

/// Remember which attachments `next`, about to be queued, adds, and to what.
fn remember_opt_ins(ctx: &Ctx<'_>, next: &rtk_policy::ConsentProjection) -> Result<()> {
    let key = rtk_codec::to_vec(&(next.space, next.principal))?;
    let applied = last_published(ctx, next.space, next.principal)?;
    if (applied.as_ref()).is_some_and(|applied| next.names_no_bridge_beyond(applied)) {
        return Ok(());
    }
    // Several may wait: whichever of them is applied by then, this one follows it.
    let before: Option<OptIns> = ctx.tx.get(OPT_INS_QUEUED, &key)?;
    let mut after = before
        .filter(|before| {
            applied
                .as_ref()
                .is_none_or(|applied| before.after.contains(applied))
        })
        .map_or_else(Vec::new, |before| before.after);
    for follows in [applied, latest_to_follow(ctx, next.space, next.principal)?] {
        after.extend(follows.filter(|follows| !after.contains(follows)));
    }
    let added = OptIns {
        attachments: next.bridge_attachments.clone(),
        after,
        threads: next.bridge_threads.clone(),
    };
    ctx.tx.put(OPT_INS_QUEUED, &key, &added)
}

/// What a message of this endpoint's principal to `space` says about derivatives where its author
/// says nothing about that one message (§8.8): what they decided for the space. An author who
/// published `allow` allows every kind but bridges, which each need an opt-in of their own
/// (§12.9). Who published `deny` says so in each message, because the message keeps it when they
/// widen their decision later. For everybody else it is the default, within the space.
pub(crate) fn standing_policy(ctx: &Ctx<'_>, space: SpaceId) -> Result<DerivativePolicy> {
    let decided = latest_own_projection(ctx, space, ctx.principal()?)?;
    let value = match decided {
        Some(decided) => decided.value,
        None => DerivativeValue::default().min(ceiling(ctx)?),
    };
    Ok(DerivativePolicy {
        quote: value,
        cross_post: value,
        snapshot: value,
        webhook: value,
        project: value,
        bridge_platforms: BTreeSet::new(),
    })
}

/// Take from `policy`, of a message this endpoint's principal is about to send to `space`, whatever
/// their published decision does not allow. The message keeps it when they widen that later (§8.8).
/// Returns whether a bridge is the only cross-post exception.
/// It adds nothing, and leaves the platforms of the bridges the message names, which are decided apart.
pub(crate) fn narrow_to_decision(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &mut DerivativePolicy,
) -> Result<bool> {
    let decided = match latest_own_projection(ctx, space, ctx.principal()?)? {
        Some(decided) => decided.value,
        None => ceiling(ctx)?,
    };
    let bridged = !policy.bridge_platforms.is_empty() && policy.cross_post != DerivativeValue::Deny;
    for value in [
        &mut policy.quote,
        &mut policy.cross_post,
        &mut policy.snapshot,
        &mut policy.webhook,
        &mut policy.project,
    ] {
        *value = (*value).min(decided);
    }
    if bridged {
        // One that forbids cross-posts outright crosses no bridge.
        policy.cross_post = policy.cross_post.max(DerivativeValue::WithinSpace);
    }
    Ok(bridged && decided == DerivativeValue::Deny)
}

/// How much a derivative decision allows: a lower value is narrower (§12.9).
fn breadth(value: DerivativeValue) -> u8 {
    match value {
        DerivativeValue::Deny => 0,
        DerivativeValue::WithinSpace => 1,
        DerivativeValue::Allow => 2,
    }
}

/// Whether `next` takes anything away from [`last_published`], even if it also grants something.
fn takes_back(next: &rtk_policy::ConsentProjection, last: &rtk_policy::ConsentProjection) -> bool {
    breadth(next.value) < breadth(last.value) || !last.names_no_bridge_beyond(next)
}

/// Whether the projection in `bytes` only takes back something of what this principal has published in
/// `space`: somebody who says no is heard at once, whoever joined meanwhile.
pub(crate) fn withdraws(ctx: &Ctx<'_>, space: SpaceId, id: OutboxId, bytes: &[u8]) -> Result<bool> {
    let next = publication(CONSENT_CONTROL, bytes)?.0;
    if needless(ctx, next.space, id)? {
        return Ok(false);
    }
    let Some(held) = last_published(ctx, space, ctx.principal()?)? else {
        return Ok(false);
    };
    let attached = next.names_no_bridge_beyond(&held);
    Ok(attached && breadth(next.value) <= breadth(held.value) && takes_back(&next, &held))
}

/// The projection in the publication `lost` of this principal, and what they published last, if that one
/// still allows what the lost one takes back.
fn still_open(
    ctx: &Ctx<'_>,
    name: &str,
    lost: &[u8],
) -> Result<Option<(rtk_policy::ConsentProjection, rtk_policy::ConsentProjection)>> {
    let scoped = intent(name, lost);
    let (mut lost, widening) = publication(name, lost)?;
    if matches!(scoped, Some(Intent::Repeat { .. }))
        || widening.is_some_and(|widening| !widening.takes_back)
    {
        return Ok(None);
    }
    // Below a refused generation it lost to nothing that counts. Then it narrows the default.
    let held =
        last_published(ctx, lost.space, lost.principal)?.unwrap_or(rtk_policy::ConsentProjection {
            cg: floor(ctx, lost.space, lost.principal)?,
            value: DerivativeValue::default(),
            bridge_attachments: BTreeSet::new(),
            bridge_threads: BTreeMap::new(),
            ..lost.clone()
        });
    if let Some(Intent::Bridges(edit)) = scoped {
        edit.apply(&held, &mut lost, false);
    }
    Ok(takes_back(&lost, &held).then_some((lost, held)))
}

/// The projection `lost` of this principal, from this device or another of theirs, was sequenced
/// after another took its generation, and was refused at every member that held that one (§12.9).
/// A tightening must reach the export boundary within `consent-freshness` plus synchronization time,
/// so what `lost` narrows is published again at the next generation: the narrower value of the two,
/// and only the bridge attachments both name. A loosening is not carried forward; its author learns
/// it lost (`cas-conflict`). So does the author of a signed widening that also takes something back: that
/// part alone is published again. One that said it takes nothing back meant to narrow nothing, whatever
/// was opened since. Where several devices carry the same one, the first to be sequenced
/// counts. Returns whether the tightening was published again.
pub(crate) fn carry_lost_tightening(
    ctx: &mut Ctx<'_>,
    thread: ThreadId,
    name: &str,
    lost: &[u8],
) -> Result<bool> {
    let Some((lost, held)) = still_open(ctx, name, lost)? else {
        return Ok(false);
    };
    let latest = latest_to_follow(ctx, lost.space, lost.principal)?;
    // What cannot leave the queue yet is checked again and again, and carried once.
    if (latest.as_ref()).is_some_and(|latest| latest.cg > lost.cg && !takes_back(&lost, latest)) {
        return Ok(true);
    }
    let latest = [&held, &lost].into_iter().chain(&latest);
    let latest = latest.max_by_key(|latest| latest.cg);
    let next = next_generation(ctx, lost.space, lost.principal, latest)?;
    // Compare the actual publications above, then carry only what still stands.
    let held_generation = held.cg;
    let mut carried = held;
    take_back(&mut carried, &lost);
    carried.cg = next;
    carried.published_at = ctx.now;
    if !crate::consent::usable(ctx)? {
        withdraw_grants(&mut carried);
    }
    queue_update(
        ctx,
        thread,
        &carried,
        Intent::Repeat {
            after: held_generation,
        },
    )?;
    Ok(true)
}

/// Queue this principal's projection for its space and remember it as the latest queued.
pub(crate) fn queue_projection(
    ctx: &mut Ctx<'_>,
    thread: ThreadId,
    projection: &rtk_policy::ConsentProjection,
) -> Result<crate::OutboxId> {
    let body = if !projection.names_a_bridge() {
        rtk_codec::to_vec(projection)?
    } else {
        let follows = latest_to_follow(ctx, projection.space, projection.principal)?;
        rtk_codec::to_vec(&BridgePublication {
            projection: projection.clone(),
            base: bridge_base(follows.as_ref())?,
        })?
    };
    queue_publication(ctx, thread, projection, CONSENT_CONTROL, body)
}

fn queue_publication(
    ctx: &mut Ctx<'_>,
    thread: ThreadId,
    projection: &rtk_policy::ConsentProjection,
    name: &str,
    body: Vec<u8>,
) -> Result<crate::OutboxId> {
    remember_opt_ins(ctx, projection)?;
    ctx.tx.delete(SAID_AGAIN, projection.space.as_bytes())?;
    ctx.tx.put(
        CONSENT_QUEUED,
        &rtk_codec::to_vec(&(projection.space, projection.principal))?,
        projection,
    )?;
    crate::outbox::queue(
        ctx,
        Compose::new(
            projection.space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: name.into(),
                body,
            }),
        ),
    )
}

/// A copied decision names the generation it follows. A bridge edit
/// cannot close the general decision or remove a bridge it never saw.
#[derive(Clone, Serialize, Deserialize)]
enum Intent {
    Repeat { after: u64 },
    Bridges(BridgeEdit),
}

type Attachments = BTreeSet<rtk_types::RegistrationId>;

/// Changes relative to what the publishing device saw. A thread without an
/// exception follows the space edit, including when a different device
/// already granted another attachment there.
#[derive(Clone, Serialize, Deserialize)]
struct BridgeEdit {
    added: Attachments,
    removed: Attachments,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    threads: BTreeMap<ThreadId, (Attachments, Attachments)>,
}

impl BridgeEdit {
    fn at(&self, thread: Option<ThreadId>) -> (&Attachments, &Attachments) {
        match thread.and_then(|id| self.threads.get(&id)) {
            Some((added, removed)) => (added, removed),
            None => (&self.added, &self.removed),
        }
    }

    fn matches(&self, next: &rtk_policy::ConsentProjection) -> bool {
        next.bridge_scopes()
            .chain(self.threads.keys().copied().map(Some))
            .all(|scope| {
                let (added, removed) = self.at(scope);
                added.is_subset(next.bridges_in(scope))
                    && removed.is_disjoint(next.bridges_in(scope))
            })
    }

    /// Only the removals survive a refused or lost publication.
    fn apply(
        &self,
        before: &rtk_policy::ConsentProjection,
        next: &mut rtk_policy::ConsentProjection,
        accepted: bool,
    ) {
        next.value = before.value;
        let threads = before
            .bridge_threads
            .keys()
            .chain(self.threads.keys())
            .copied();
        next.name_bridges(threads, |scope| {
            let (added, removed) = self.at(scope);
            let mut named: Attachments = before
                .bridges_in(scope)
                .difference(removed)
                .copied()
                .collect();
            if accepted {
                named.extend(added);
            }
            named
        });
    }
}

#[derive(Serialize, Deserialize)]
struct Update {
    projection: rtk_policy::ConsentProjection,
    intent: Intent,
}

fn intent(name: &str, bytes: &[u8]) -> Option<Intent> {
    (name == CONSENT_CONTROL)
        .then(|| rtk_codec::from_slice::<Update>(bytes).ok())
        .flatten()
        .map(|update| update.intent)
}

fn queue_update(
    ctx: &mut Ctx<'_>,
    thread: ThreadId,
    projection: &rtk_policy::ConsentProjection,
    intent: Intent,
) -> Result<OutboxId> {
    let body = rtk_codec::to_vec(&Update {
        projection: projection.clone(),
        intent,
    })?;
    queue_publication(ctx, thread, projection, CONSENT_CONTROL, body)
}

pub(crate) fn queue_bridges(
    ctx: &mut Ctx<'_>,
    thread: ThreadId,
    projection: &rtk_policy::ConsentProjection,
    before: Option<&rtk_policy::ConsentProjection>,
) -> Result<OutboxId> {
    let empty = Attachments::new();
    let changes = |scope| {
        let old = before.map_or(&empty, |p| p.bridges_in(scope));
        let new = projection.bridges_in(scope);
        (
            new.difference(old).copied().collect(),
            old.difference(new).copied().collect(),
        )
    };
    let (added, removed) = changes(None);
    let threads = projection
        .bridge_threads
        .keys()
        .chain(before.into_iter().flat_map(|p| p.bridge_threads.keys()))
        .map(|&thread| (thread, changes(Some(thread))))
        .filter(|(_, (add, remove))| add != &added || remove != &removed)
        .collect();
    queue_update(
        ctx,
        thread,
        projection,
        Intent::Bridges(BridgeEdit {
            added,
            removed,
            threads,
        }),
    )
}

/// What a [`WIDENING_CONTROL`] carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Widening {
    projection: rtk_policy::ConsentProjection,
    decision: SignedControllerStatement,
    /// Whether it takes anything away from what its author published before ([`takes_back`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    takes_back: bool,
}

/// Whether the widening in `bytes` takes something from somebody ([`crate::state_control::takes_away`]).
/// One that nobody can read is void in any case.
pub(crate) fn widening_takes_away(bytes: &[u8]) -> bool {
    rtk_codec::from_slice::<Widening>(bytes).is_ok_and(|widening| widening.takes_back)
}

/// A queued publication can grant access even at the same breadth as before:
/// its fresh timestamp extends the permission. Tightenings can still leave.
pub(crate) fn grants_consent(name: &str, bytes: &[u8]) -> Result<bool> {
    if !matches!(name, CONSENT_CONTROL | WIDENING_CONTROL) {
        return Ok(false);
    }
    let (p, _) = publication(name, bytes)?;
    Ok(p.value == DerivativeValue::Allow || p.names_a_bridge())
}

/// Keep a queued refusal or in-space decision without refreshing any bridge.
/// A first bridge opt-in carries no general decision of its own.
pub(crate) fn strip_withdrawn_bridges(ctx: &Ctx<'_>, payload: &mut Payload) -> Result<bool> {
    let Payload::Control(ControlPayload::Domain { name, body }) = payload else {
        return Ok(false);
    };
    if !matches!(name.as_str(), CONSENT_CONTROL | WIDENING_CONTROL) || crate::consent::usable(ctx)?
    {
        return Ok(false);
    }
    let (mut projection, widening) = publication(name, body)?;
    if projection.value == DerivativeValue::Allow
        || !projection.names_a_bridge()
        || intent(name, body).is_some()
    {
        return Ok(false);
    }
    withdraw_grants(&mut projection);
    *body = match widening {
        Some(widening) => rtk_codec::to_vec(&Widening {
            projection,
            takes_back: true,
            ..widening
        })?,
        None => rtk_codec::to_vec(&projection)?,
    };
    Ok(true)
}

/// A plain publication may opt into a bridge. Bind additions to the exact
/// preceding decision, including its generation. An unanswered frame can
/// then be sequenced after another device's withdrawal without undoing it.
#[derive(Serialize, Deserialize)]
struct BridgePublication {
    projection: rtk_policy::ConsentProjection,
    base: [u8; 32],
}

fn bridge_base(held: Option<&rtk_policy::ConsentProjection>) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.bridge-consent-base/1",
        &held,
    )?)
}

fn lost_base(
    bytes: &[u8],
    next: &rtk_policy::ConsentProjection,
    held: Option<&rtk_policy::ConsentProjection>,
) -> Result<bool> {
    if !next.names_a_bridge() || held.is_some_and(|held| next.names_no_bridge_beyond(held)) {
        return Ok(false);
    }
    let base = bridge_base(held)?;
    Ok(rtk_codec::from_slice::<BridgePublication>(bytes).is_ok_and(|said| said.base != base))
}

/// The projection a control of this module publishes, and the widening it is, if it is one.
fn publication(
    name: &str,
    bytes: &[u8],
) -> Result<(rtk_policy::ConsentProjection, Option<Widening>)> {
    if name == WIDENING_CONTROL {
        let widening: Widening = rtk_codec::from_slice(bytes)?;
        return Ok((widening.projection.clone(), Some(widening)));
    }
    if let Ok(said) = rtk_codec::from_slice::<BridgePublication>(bytes) {
        return Ok((said.projection, None));
    }
    if let Ok(update) = rtk_codec::from_slice::<Update>(bytes) {
        return Ok((update.projection, None));
    }
    Ok((rtk_codec::from_slice(bytes)?, None))
}

/// Whether `decision` is the author's own to publish exactly `next` (§12.9 `consent:loosen`): it names
/// this value for this space, in place of the generation right before it. So it counts once. Whatever was
/// published after that generation, a withdrawal first of all, has taken its place, however late or often
/// the same decision arrives. Everybody reads that alike; whether it counts is for [`decided`].
fn names(decision: &SignedControllerStatement, next: &rtk_policy::ConsentProjection) -> bool {
    let ControllerStatementBody::DerivativeLoosen { space, base, value } =
        *decision.statement.body.opened()
    else {
        return false;
    };
    decision.statement.principal == next.principal
        && space == next.space
        && value == next.value
        && base.checked_add(1) == Some(next.cg)
}

/// Whether the author's controllers signed `decision` so that it counts for `next`, which it [`names`],
/// as far as this endpoint can tell.
fn decided(
    ctx: &Ctx<'_>,
    next: &rtk_policy::ConsentProjection,
    decision: &SignedControllerStatement,
) -> Result<bool> {
    Ok(crate::governance::counts_at_once(ctx, decision)?
        || crate::identity_journal::unopposed(ctx, decision, next.published_at)?)
}

/// A projection of `sender` that was refused still took its generation (§12.9 "Rollback"), and if its
/// header says that it takes something away, it does ([`Proof::take_back`]): that needs no signature and no
/// right moment (§4.5). It does nothing else, whatever it was refused for: only [`apply_consent`] makes
/// something count. What that wrote was rolled back with the message.
/// Run at the time the message was sequenced, as [`apply_consent`] is.
pub(crate) fn generation_seen(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    header: &rtk_proto::SignedHeader,
    sealed: &SealedBody,
) -> Result<()> {
    let Payload::Control(ControlPayload::Domain { name, body }) = &sealed.payload else {
        return Ok(());
    };
    if name != CONSENT_CONTROL && name != WIDENING_CONTROL {
        return Ok(());
    }
    // One that is void by its form changes nothing. Who has only the header ignores it, and the other
    // members refuse some of them before they come here.
    let roster = crate::space::roster(ctx, space)?;
    if crate::state_control::check_form(header, sealed, &roster).is_err() {
        return Ok(());
    }
    let Ok((refused, widening)) = publication(name, body) else {
        return Ok(());
    };
    if (refused.principal, refused.space) != (sender, space) {
        return Ok(());
    }
    let intent = intent(name, body);
    // Even an obsolete retry consumes its number. Never give the old
    // decision a new date or take back an intervening opening.
    let repeat = matches!(intent, Some(Intent::Repeat { .. }));
    let mut refused = refused;
    if let Some(before) = last_published(ctx, space, sender)? {
        if refused.cg <= before.cg && intent.is_some() {
            return Ok(());
        }
        if let Some(Intent::Bridges(edit)) = intent {
            edit.apply(&before, &mut refused, false);
        }
        if !repeat {
            let heard = (false, says_so(header) && !received_retry(ctx, header)?);
            remember(ctx, Some(&before), &refused, widening.as_ref(), heard)?;
        }
    }
    match recorded_projection(ctx.tx, space, sender)? {
        Some(held) if refused.cg > held.cg => {
            let mut proof = snapshot(ctx, held)?;
            proof.take_back(&refused, !repeat && says_so(header));
            if proof.narrow.value == DerivativeValue::Deny {
                proof.default_only = false;
            }
            hold(ctx, &proof)?;
        }
        // Where nothing is held yet there is nothing to take away.
        None if refused.cg > floor(ctx, space, sender)? => {
            let key = floor_key(space, sender);
            ctx.tx.put(FLOORS, &key, &refused.cg)?;
        }
        _ => {}
    }
    Ok(())
}

/// The publication `name` with `bytes` of `sender` was just refused with `error`. Where another projection
/// of this principal's took its generation first, what it takes back is published again by every device of
/// theirs (§12.9). Refused under a generation of its own, it took away as it is ([`generation_seen`]).
/// Returns whether it is published again.
///
/// While a gap is repaired the state is not the last one yet, and [`repairing`] looks at the end what is
/// still to be taken back.
pub(crate) fn refused(
    ctx: &mut Ctx<'_>,
    sender: PrincipalId,
    header: &rtk_proto::SignedHeader,
    (name, bytes): (&str, &[u8]),
    error: &SdkError,
) -> Result<bool> {
    if !matches!(
        error,
        SdkError::Policy(rtk_policy::PolicyError::ProjectionRegressed)
    ) || sender != ctx.principal()?
    {
        return Ok(false);
    }
    let (mut publication, widening) = publication(name, bytes)?;
    let intent = intent(name, bytes);
    if matches!(intent, Some(Intent::Repeat { .. })) {
        return Ok(false);
    }
    let space = publication.space;
    let before = last_published(ctx, space, sender)?;
    let held = match &before {
        Some(before) => before.cg,
        None => floor(ctx, space, sender)?,
    };
    if let Some(Intent::Bridges(edit)) = &intent {
        let Some(prior) = before.as_ref() else {
            return Ok(false);
        };
        edit.apply(prior, &mut publication, false);
    }
    if publication.cg > held
        // Older devices sent an initial bridge list without an explicit scope.
        || (intent.is_none() && publication.cg == 1 && publication.names_a_bridge())
        || ctx.repairing.get()
        || widening.is_some_and(|widening| !widening.takes_back)
    {
        return Ok(false);
    }
    if !received_retry(ctx, header)? {
        // It was sequenced after what is held, whatever its own number.
        let mut known = Refusals::of(ctx, space)?;
        known.refuse(&publication, held, before.as_ref(), true);
        ctx.tx.put(REFUSALS, space.as_bytes(), &known)?;
    }
    say_again(ctx, space)
}

/// Run `repair`, which judges a part of the log of `space` again, and then publish what this principal
/// lost in it.
pub(crate) fn repairing(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    repair: impl FnOnce(&mut Ctx<'_>) -> Result<()>,
) -> Result<()> {
    ctx.repairing.set(true);
    let repaired = repair(ctx);
    ctx.repairing.set(false);
    repaired?;
    say_again(ctx, space).map(drop)
}

/// Take the publication in `bytes`, sequenced after what this endpoint holds of its author, and hold what
/// follows from it. It is refused unless it counts, or will once a widening is confirmed: that follows
/// from the publications alone, so every member says the same.
pub(crate) fn apply_consent(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    header: &rtk_proto::SignedHeader,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let (mut next, widening) = publication(name, bytes)?;
    let intent = intent(name, bytes);
    if next.cg == 0 || next.principal != sender || next.space != space || !dated(ctx, &next) {
        return Err(Outcome::PolicyDenied.into());
    }
    if widening.is_none() && lost_base(bytes, &next, last_published(ctx, space, sender)?.as_ref())?
    {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Control,
            "bridge publication lost its preceding decision",
            space,
            sender
        );
        return Err(rtk_policy::PolicyError::ProjectionRegressed.into());
    }
    let stored = recorded_projection(ctx.tx, space, sender)?;
    let bridges = matches!(intent, Some(Intent::Bridges(_)));
    if let Some(Intent::Bridges(edit)) = &intent
        && !edit.matches(&next)
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    if let Some(Intent::Repeat { after }) = &intent
        && stored.as_ref().map_or(floor(ctx, space, sender)?, |p| p.cg) != *after
    {
        return Err(rtk_policy::PolicyError::ProjectionRegressed.into());
    }
    let counts = match stored {
        None if widening.is_none() && next.cg > floor(ctx, space, sender)? => {
            if bridges {
                next.value = DerivativeValue::WithinSpace;
            }
            hold(
                ctx,
                &Proof {
                    narrow: next.clone(),
                    wider: Vec::new(),
                    default_only: bridges,
                },
            )?;
            ctx.tx.delete(FLOORS, &floor_key(space, sender))?;
            if !bridges {
                remember(ctx, None, &next, None, (true, true))?;
            }
            true
        }
        None => false,
        Some(held) => {
            let later = next.cg > held.cg;
            let mut proof = snapshot(ctx, held)?;
            let before = proof.widest().clone();
            if let Some(Intent::Bridges(edit)) = &intent {
                edit.apply(&before, &mut next, true);
            }
            if later && proof.advance(&next, widening.clone(), says_so(header), bridges) {
                hold(ctx, &proof)?;
                if !matches!(intent, Some(Intent::Repeat { .. })) {
                    remember(ctx, Some(&before), &next, widening.as_ref(), (true, true))?;
                }
                true
            } else {
                *proof.widest() == next
            }
        }
    };
    if !counts {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Consent,
            "derivative publication did not follow current generation or widened without authority",
            space,
            sender,
            generation = next.cg
        );
        return Err(rtk_policy::PolicyError::ProjectionRegressed.into());
    }
    Ok(())
}

/// Whether the control `name` with `bytes`, which this device sent and just applied, is a widening that it
/// cannot confirm itself. The others hold it until they can, and its sender hears of the conflict.
pub(crate) fn waits_for_confirmation(ctx: &Ctx<'_>, name: &str, bytes: &[u8]) -> Result<bool> {
    let (sent, decision) = publication(name, bytes)?;
    Ok(decision.is_some()
        && recorded_projection(ctx.tx, sent.space, sent.principal)?.as_ref() != Some(&sent))
}

/// Whether the header says that its publication takes something away ([`crate::state_control::takes_away`]).
fn says_so(header: &rtk_proto::SignedHeader) -> bool {
    header.statement.op_class == rtk_types::OpClass::Control
}

fn dated(ctx: &Ctx<'_>, projection: &rtk_policy::ConsentProjection) -> bool {
    projection.published_at <= ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
}

/// Refuse a decision that the author's own manifest does not cover (§12.9).
fn covered(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    me: PrincipalId,
    value: DerivativeValue,
) -> Result<()> {
    if value == DerivativeValue::Allow {
        crate::withdrawal::require_named(ctx.tx, "consent.manifest")?;
    }
    let action = rtk_proto::ConsentAction::Derivatives;
    if value > ceiling(ctx)?
        || value != DerivativeValue::Deny
            && !crate::consent::decide(ctx, action, record, me, None)?.is_allow()
    {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    Ok(())
}

/// The decision of this principal in `space` that `value` would widen: the applied one, and only while
/// no other of this device waits. One that waits has no place in the space yet. Another device's
/// withdrawal can still take its generation, and a widening of that number would undo it.
fn widenable(
    ctx: &Ctx<'_>,
    space: SpaceId,
    value: DerivativeValue,
) -> Result<rtk_policy::ConsentProjection> {
    let record = crate::space::load(ctx.tx, space)?;
    let me = ctx.principal()?;
    covered(ctx, &record, me, value)?;
    match renewable_projection(ctx, space, me)? {
        // Compare with what counts here, but carry the attachments that the author published.
        Some(last)
            if projection(ctx, space, me)?
                .is_some_and(|held| breadth(value) > breadth(held.value)) =>
        {
            Ok(last)
        }
        None if latest_to_follow(ctx, space, me)?.is_some() => Err(Outcome::CasConflict.into()),
        _ => Err(Outcome::NotFound.into()),
    }
}

const SCHEDULED: &str = "derivative-decisions";
const PROOFS: &str = "derivative-proofs";
/// The widenings this endpoint confirmed, by digest.
const CONFIRMED: &str = "derivative-widenings-confirmed";

fn follows(
    next: &rtk_policy::ConsentProjection,
    old: &rtk_policy::ConsentProjection,
    decision: &SignedControllerStatement,
) -> bool {
    old.cg.checked_add(1) == Some(next.cg)
        // A signed change of the general decision may drop opt-ins, never add them.
        && next.names_no_bridge_beyond(old)
        && names(decision, next)
}

/// What an author published last, as it holds whatever this endpoint can confirm. Members read the same
/// controller journal at different times, so this follows from the publications alone and is the same for
/// everybody who read them; what a device could confirm is never part of it.
///
/// `narrow` is what holds while no widening is confirmed. Each of `wider` holds instead once its own
/// decision is, the widest confirmed one first. All of them follow every publication
/// ([`Proof::advance`]), so a confirmation that comes late opens only what was not taken back since.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Proof {
    pub(crate) narrow: rtk_policy::ConsentProjection,
    /// Equal breadth can have independent controller evidence.
    wider: Vec<Wider>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    default_only: bool,
}

/// What holds once the controllers' decision in `by` is confirmed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Wider {
    held: rtk_policy::ConsentProjection,
    by: Widening,
}

impl Proof {
    /// What the author published last, and all that any of the cases permits: each allows no more, in
    /// value and bridges, than the wider ones.
    fn widest(&self) -> &rtk_policy::ConsentProjection {
        self.wider.last().map_or(&self.narrow, |wider| &wider.held)
    }

    fn cases(&mut self) -> impl Iterator<Item = &mut rtk_policy::ConsentProjection> {
        let wider = self.wider.iter_mut().map(|wider| &mut wider.held);
        wider.chain([&mut self.narrow])
    }

    /// What a test makes a device say that somebody decided.
    #[cfg(feature = "test-support")]
    pub(crate) fn unsigned(narrow: rtk_policy::ConsentProjection) -> Self {
        Self {
            narrow,
            wider: Vec::new(),
            default_only: false,
        }
    }

    /// Follow `next`, a later publication, in each case by one rule: where it widens nothing it takes the
    /// place of what is held, and where it does it only takes back ([`take_back`]). One that is signed only
    /// takes back in every case, because what it permits stands on its own confirmation alone. Returns whether it
    /// counts anywhere; if not, or if it was signed for something else than what it follows, nothing changes.
    /// Nor does it count where it takes something away and its header does not say so (`says`).
    fn advance(
        &mut self,
        next: &rtk_policy::ConsentProjection,
        widening: Option<Widening>,
        says: bool,
        bridges: bool,
    ) -> bool {
        let counts = match &widening {
            // An earlier, broader decision may be impossible to confirm.
            Some(widening) => {
                follows(next, self.widest(), &widening.decision)
                    && breadth(next.value) > breadth(self.narrow.value)
            }
            None => self.default_only || !widens(next, self.widest()),
        };
        if !counts || !says && takes_back(next, self.widest()) {
            return false;
        }
        let first = self.default_only && widening.is_none();
        self.default_only &= bridges;
        for held in self.cases() {
            if widening.is_some() || !first && widens(next, held) {
                take_back(held, next);
            } else {
                *held = next.clone();
            }
        }
        self.wider.extend(widening.map(|by| Wider {
            held: next.clone(),
            by,
        }));
        self.settle();
        true
    }

    /// Follow `refused`, a later publication that does not count. It takes nothing but the generation unless
    /// its header `says` that it takes something away, because whoever has only that could not know.
    fn take_back(&mut self, refused: &rtk_policy::ConsentProjection, says: bool) {
        for held in self.cases() {
            if says {
                take_back(held, refused);
            } else {
                held.cg = refused.cg;
            }
        }
        self.settle();
    }

    /// A later signature at the same breadth may be unverifiable by a
    /// reader that already confirmed the first. Keep both until narrowed.
    fn settle(&mut self) {
        for case in std::mem::take(&mut self.wider).into_iter().rev() {
            let below = self.wider.last().map(|wider| breadth(wider.held.value));
            let opens = breadth(case.held.value);
            if opens > breadth(self.narrow.value) && below.is_none_or(|below| opens <= below) {
                self.wider.push(case);
            }
        }
        self.wider.reverse();
    }
}

/// Take from `held` the generation of `next` and what that does not allow. Nobody has to sign what only
/// takes back (§4.5, §12.9). It adds nothing, and what is held grows no younger.
fn take_back(held: &mut rtk_policy::ConsentProjection, next: &rtk_policy::ConsentProjection) {
    held.cg = next.cg;
    if breadth(next.value) < breadth(held.value) {
        held.value = next.value;
    }
    held.keep_bridges_of(next);
}

pub(crate) fn snapshot(ctx: &Ctx<'_>, current: rtk_policy::ConsentProjection) -> Result<Proof> {
    Ok(ctx
        .tx
        .get::<Proof>(PROOFS, &proof_key(current.principal, current.space))?
        .unwrap_or(Proof {
            narrow: current,
            wider: Vec::new(),
            default_only: false,
        }))
}

/// What `author` published last in `space`, whether or not this endpoint can confirm it. It permits what
/// anybody may hold of theirs, so whatever takes something back, or follows it, is measured by this one.
pub(crate) fn last_published(
    ctx: &Ctx<'_>,
    space: SpaceId,
    author: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    recorded_projection(ctx.tx, space, author)?
        .map(|held| Ok(snapshot(ctx, held)?.widest().clone()))
        .transpose()
}

/// Whether this endpoint can confirm `widening`, or once could. It stays confirmed after the author's
/// controllers changed, and where the state is taken over or repaired. That is this device's own
/// knowledge, so it is kept apart from the [`Proof`] that all members share.
fn confirmed(ctx: &Ctx<'_>, widening: &Widening) -> Result<bool> {
    let key = rtk_proto::tagged_digest("ratatoskr.derivative-widening", widening)?;
    if ctx.tx.exists(CONFIRMED, &key)? {
        return Ok(true);
    }
    let decided = decided(ctx, &widening.projection, &widening.decision)?;
    if decided {
        ctx.tx.put(CONFIRMED, &key, &())?;
    }
    Ok(decided)
}

/// Keep `proof` and hold what counts of it now.
fn hold(ctx: &Ctx<'_>, proof: &Proof) -> Result<rtk_policy::ConsentProjection> {
    let narrow = &proof.narrow;
    let mut current = narrow;
    for Wider { held, by } in proof.wider.iter().rev() {
        if confirmed(ctx, by)? {
            current = held;
            break;
        }
    }
    let key = proof_key(narrow.principal, narrow.space);
    if proof.wider.is_empty() && !proof.default_only {
        ctx.tx.delete(PROOFS, &key)?;
    } else {
        ctx.tx.put(PROOFS, &key, proof)?;
    }
    let key = rtk_codec::to_vec(&(narrow.space, narrow.principal))?;
    ctx.tx.put(CONSENT, &key, current)?;
    Ok(current.clone())
}

/// Take over what another member hands to this one, and confirm it here.
pub(crate) fn inherit(ctx: &Ctx<'_>, proof: &Proof) -> Result<()> {
    let narrow = &proof.narrow;
    if proof.default_only
        && (!proof.wider.is_empty() || narrow.value != DerivativeValue::WithinSpace)
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let mut below = narrow;
    for Wider { held, by } in &proof.wider {
        let signed = &by.projection;
        if (held.space, held.principal, held.cg) != (narrow.space, narrow.principal, narrow.cg)
            || (signed.space, signed.principal) != (narrow.space, narrow.principal)
            || !names(&by.decision, signed)
            || signed.cg > held.cg
            || breadth(held.value) > breadth(signed.value)
            || breadth(held.value) <= breadth(narrow.value)
            || breadth(held.value) < breadth(below.value)
            || !below.names_no_bridge_beyond(held)
            || !dated(ctx, held)
            || !dated(ctx, signed)
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        below = held;
    }
    hold(ctx, proof).map(drop)
}
const RELAXED: &str = "relaxed-messages";

fn proof_key(sender: PrincipalId, space: SpaceId) -> Vec<u8> {
    [sender.as_bytes().as_slice(), space.as_bytes()].concat()
}

/// A decision can reach the space before this member reads the controller journal. Look again at what
/// waits for that.
pub(crate) fn reconsider(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    for (_, proof) in ctx.tx.scan::<Proof>(PROOFS, principal.as_bytes())? {
        hold(ctx, &proof)?;
    }
    Ok(())
}

/// Journal replay runs with an immutable context. The normal projection
/// publisher moves these into the outbox in a writing transaction.
pub(crate) fn schedule(ctx: &Ctx<'_>, decision: &SignedControllerStatement) -> Result<()> {
    ctx.tx.put(SCHEDULED, &decision.digest()?, decision)
}

fn queue_decision(ctx: &mut Ctx<'_>, key: &[u8]) -> Result<Option<OutboxId>> {
    let decision = match ctx.tx.get::<SignedControllerStatement>(SCHEDULED, key) {
        Ok(Some(decision)) => decision,
        Ok(None) => return Ok(None),
        Err(error) if crate::receive::permanent_fault(&error) => {
            note!(
                Warn,
                Step::Consent,
                "unreadable derivative decision deferred",
                outcome = error.outcome()
            );
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let digest = decision.digest()?;
    if digest.as_slice() != key {
        note!(
            Warn,
            Step::Consent,
            "misplaced derivative decision deferred: its key is not its digest"
        );
        return Ok(None);
    }
    // Every device reads the principal's journal, but only a device
    // in the target space can publish this control.
    let space = match decision.statement.body.opened() {
        ControllerStatementBody::DerivativeRelax { target, .. } => target.space,
        ControllerStatementBody::LiftThread { space, .. }
        | ControllerStatementBody::DerivativeLoosen { space, .. } => *space,
        _ => return Err(Outcome::Malformed.into()),
    };
    if crate::space::find(ctx.tx, space)?.is_none_or(|record| {
        matches!(
            record.state,
            crate::SpaceState::Removed | crate::SpaceState::Leaving | crate::SpaceState::Closed
        )
    }) {
        ctx.tx.delete(SCHEDULED, &digest)?;
        return Ok(None);
    }
    if !crate::governance::counts_at_once(ctx, &decision)?
        && !crate::identity_journal::unopposed(ctx, &decision, ctx.now)?
    {
        return Ok(None);
    }
    let id = match *decision.statement.body.opened() {
        ControllerStatementBody::LiftThread { .. } => {
            match crate::governance::queue_lift(ctx, decision) {
                Err(SdkError::Outcome(Outcome::CasConflict)) => {
                    ctx.tx.delete(SCHEDULED, &digest)?;
                    return Ok(None);
                }
                other => other?,
            }
        }
        ControllerStatementBody::DerivativeLoosen { space, base, .. } => {
            if recorded_projection(ctx.tx, space, ctx.principal()?)?.is_some_and(|p| p.cg > base) {
                ctx.tx.delete(SCHEDULED, &digest)?;
                return Ok(None);
            }
            queue_widening(ctx, decision)?
        }
        ControllerStatementBody::DerivativeRelax { target, .. } => {
            crate::identity_journal::require_high_risk(ctx)?;
            let record = crate::space::load(ctx.tx, target.space)?;
            crate::outbox::queue(
                ctx,
                Compose::new(
                    target.space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: RELAX_CONTROL.into(),
                        body: rtk_codec::to_vec(&decision)?,
                    }),
                ),
            )?
        }
        _ => return Err(Outcome::Malformed.into()),
    };
    ctx.tx.delete(SCHEDULED, &digest)?;
    Ok(Some(id))
}

#[derive(Serialize, Deserialize)]
struct Relaxation {
    publication: MessageRef,
    at: Timestamp,
    decision: SignedControllerStatement,
}

// Sort newest first within a target. An exclusive scan after a reply's
// key then starts at the last decision strictly before the reply (§12.9).
fn relaxation_key(prefix: &[u8], seq: rtk_types::Seq) -> Vec<u8> {
    [prefix, &(!seq.0).to_be_bytes()].concat()
}

pub(crate) fn receive_relaxation(
    ctx: &Ctx<'_>,
    message: MessageRef,
    sender: PrincipalId,
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let decision: SignedControllerStatement = rtk_codec::from_slice(bytes)?;
    let ControllerStatementBody::DerivativeRelax { target, .. } = *decision.statement.body.opened()
    else {
        return Err(Outcome::Malformed.into());
    };
    if target.space != message.space
        || target.seq >= message.seq
        || sender != decision.statement.principal
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let Some(held) = crate::receive::message(ctx.tx, target.space, target.seq)? else {
        return Ok(());
    };
    if held.sender != sender || held.reference() != target || !held.has_content() {
        return Err(Outcome::PolicyDenied.into());
    }
    // Only its author can publish this, and a receiver checks its authority
    // at use, including any veto read since it arrived.
    let prefix = rtk_proto::tagged_digest("ratatoskr.derivative-relax", &target)?;
    ctx.tx.put(
        RELAXED,
        &relaxation_key(&prefix, message.seq),
        &Relaxation {
            publication: message,
            at,
            decision,
        },
    )
}

pub(crate) fn relaxed(
    ctx: &Ctx<'_>,
    reference: MessageRef,
    author: PrincipalId,
    before: Option<rtk_types::Seq>,
) -> Result<Option<DerivativePolicy>> {
    let prefix = rtk_proto::tagged_digest("ratatoskr.derivative-relax", &reference)?;
    let mut unopposed = None;
    let mut after = before.map(|seq| relaxation_key(&prefix, seq));
    loop {
        let rows = ctx
            .tx
            .scan_after::<Relaxation>(RELAXED, &prefix, after.as_deref(), 8)?;
        if rows.is_empty() {
            return Ok(None);
        }
        for (key, held) in rows {
            after = Some(key);
            if held.decision.statement.principal != author {
                continue;
            }
            let ControllerStatementBody::DerivativeRelax { target, policy } =
                held.decision.statement.body.opened()
            else {
                continue;
            };
            if *target != reference {
                continue;
            }
            if !crate::governance::counts_at_once(ctx, &held.decision)? {
                let times = match &unopposed {
                    Some(times) => times,
                    None => {
                        unopposed.insert(crate::identity_journal::unopposed_times(ctx, author)?)
                    }
                };
                if times
                    .get(&held.decision.digest()?)
                    .is_none_or(|at| *at > held.at)
                {
                    continue;
                }
            }
            return Ok(Some(policy.clone()));
        }
    }
}

fn queue_widening(ctx: &mut Ctx<'_>, decision: SignedControllerStatement) -> Result<OutboxId> {
    let ControllerStatementBody::DerivativeLoosen { space, base, value } =
        *decision.statement.body.opened()
    else {
        return Err(Outcome::Malformed.into());
    };
    // Whoever just recovered this principal waits until nobody objected (§4.6).
    crate::identity_journal::require_high_risk(ctx)?;
    let held = check_base(ctx, space, base, value)?;
    let projection = rtk_policy::ConsentProjection {
        cg: base
            .checked_add(1)
            .ok_or(SdkError::Outcome(Outcome::Malformed))?,
        value,
        published_at: ctx.now,
        ..held
    };
    if !names(&decision, &projection) || !decided(ctx, &projection, &decision)? {
        return Err(Outcome::PolicyDenied.into());
    }
    let thread = crate::space::load(ctx.tx, space)?.main_thread;
    let key = rtk_codec::to_vec(&(space, projection.principal))?;
    ctx.tx.put(WIDENING_QUEUED, &key, &projection.cg)?;
    // An author without a usable manifest no longer permits the bridges of the base, and a widening of what
    // counts here may still be narrower than what they published last.
    let last = last_published(ctx, space, projection.principal)?;
    let takes_back = last.is_some_and(|last| takes_back(&projection, &last));
    let body = rtk_codec::to_vec(&Widening {
        projection: projection.clone(),
        decision,
        takes_back,
    })?;
    queue_publication(ctx, thread, &projection, WIDENING_CONTROL, body)
}

pub(crate) fn check_base(
    ctx: &Ctx<'_>,
    space: SpaceId,
    base: u64,
    value: DerivativeValue,
) -> Result<rtk_policy::ConsentProjection> {
    let held = widenable(ctx, space, value)?;
    if held.cg != base {
        return Err(Outcome::CasConflict.into());
    }
    Ok(held)
}

impl Endpoint {
    /// Publish decisions after their controller window ends (§12.9).
    pub async fn publish_derivative_decisions(&self) -> Result<bool> {
        let decisions = self
            .run(|ctx| ctx.tx.keys_after(SCHEDULED, &[], &[], usize::MAX))
            .await?;
        let mut sent = false;
        for key in decisions {
            let result = self.run_changed(move |ctx| queue_decision(ctx, &key)).await;
            match crate::receive::verdict(result)? {
                Ok(id) => sent |= id.is_some(),
                Err(outcome) => {
                    note!(
                        Warn,
                        Step::Consent,
                        "derivative decision awaits publication",
                        outcome
                    )
                }
            }
        }
        Ok(sent)
    }

    /// Publish again what this author decided about derivatives of their messages, before others
    /// stop counting it (§3.9, §12.9): the decision stands until they change it. Only `allow`
    /// needs that, because whoever holds no fresh decision assumes `within-space`. One that the
    /// author's manifest no longer covers, including any bridge opt-in, is left to lapse.
    /// A disconnected device or one that has yet to read the entire space renews nothing.
    /// Another device may have withdrawn the decision.
    /// Returns whether anything was queued.
    pub async fn renew_derivative_consent(&self, client: &BrokerClient) -> Result<bool> {
        fn due(
            ctx: &mut Ctx<'_>,
            space: SpaceId,
        ) -> Result<Option<(ThreadId, rtk_policy::ConsentProjection)>> {
            let record = crate::space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let Some(held) = renewable_projection(ctx, space, me)? else {
                return Ok(None);
            };
            let half = ctx.bounds()?.consent_freshness().as_millis() / 2;
            if held.value != DerivativeValue::Allow
                || !record.is_operational()
                || ctx.now.saturating_since(held.published_at).as_millis() < half
            {
                return Ok(None);
            }
            let action = rtk_proto::ConsentAction::Derivatives;
            let covered = crate::consent::decide(ctx, action, &record, me, None)?.is_allow()
                && crate::bridge_support::can_renew(ctx, &held)?;
            Ok(covered.then_some((record.main_thread, held)))
        }
        let mut renewed = self.publish_derivative_decisions().await?;
        for space in self.spaces().await? {
            let connected = matches!(
                *client.status().borrow(),
                crate::ClientStatus::Connected { .. }
            );
            if !connected || !self.inner.read_to_end.contains(&space, None) {
                continue;
            }
            // Before the renewal: what the operator lowered meanwhile must not stay open.
            renewed |= self
                .run_changed(move |ctx| {
                    let record = crate::space::load(ctx.tx, space)?;
                    if !record.is_operational() {
                        return Ok(false);
                    }
                    publish_withdrawal(ctx, &record).map(|id| id.is_some())
                })
                .await?;
            if self.run(move |ctx| due(ctx, space)).await?.is_none() {
                continue;
            }
            renewed |= self
                .run_changed(move |ctx| {
                    // Decided again inside the writing transaction.
                    let Some((thread, held)) = due(ctx, space)? else {
                        return Ok(false);
                    };
                    let next = rtk_policy::ConsentProjection {
                        cg: held
                            .cg
                            .checked_add(1)
                            .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                        published_at: ctx.now,
                        ..held
                    };
                    queue_projection(ctx, thread, &next).map(|_| true)
                })
                .await?;
        }
        Ok(renewed)
    }

    /// What this author's controllers have to sign so that `value` replaces the narrower decision in
    /// force in `space` (§12.9 `consent:loosen`). [`Self::widen_derivative_consent`] publishes it.
    /// `not-found` where nothing narrower is published, so that nobody has to sign anything, and
    /// `cas-conflict` while another decision of this device waits to be sent.
    pub async fn derivative_widening(
        &self,
        space: SpaceId,
        value: DerivativeValue,
    ) -> Result<ControllerStatementBody> {
        self.run(move |ctx| {
            let held = widenable(ctx, space, value)?;
            Ok(ControllerStatementBody::DerivativeLoosen {
                space,
                base: held.cg,
                value,
            })
        })
        .await
    }

    /// Publish the wider decision about derivatives that this author's controllers signed (§12.9).
    /// It replaces only the decision it names: `cas-conflict` once another was published since. It
    /// needs two of their keys, as every loosening that is to count at once (F1).
    pub async fn widen_derivative_consent(
        &self,
        decision: SignedControllerStatement,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            if matches!(
                decision.statement.body.opened(),
                ControllerStatementBody::LiftThread { .. }
            ) {
                crate::governance::queue_lift(ctx, decision)
            } else {
                queue_widening(ctx, decision)
            }
        })
        .await
    }

    /// Publish the author's current derivative decision in-group. A device can narrow an
    /// existing projection. Loosening requires [`Self::widen_derivative_consent`], never this call.
    pub async fn publish_derivative_consent(
        &self,
        space: SpaceId,
        value: DerivativeValue,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            covered(ctx, &record, me, value)?;
            let old = latest_to_follow(ctx, space, me)?;
            // Neither an unconfirmed publication nor a pending withdrawal authorizes a grant.
            for held in projection(ctx, space, me)?.iter().chain(&old) {
                if breadth(value) > breadth(held.value) && !default_only(ctx, held)? {
                    return Err(Outcome::CeremonyRequired.into());
                }
            }
            let projection = rtk_policy::ConsentProjection {
                principal: me,
                space,
                cg: next_generation(ctx, space, me, old.as_ref())?,
                value,
                // The general decision is not a bridge decision: the attachments the author's
                // manifest names stay named, and only their own sync changes them.
                bridge_attachments: old
                    .as_ref()
                    .map(|p| p.bridge_attachments.clone())
                    .unwrap_or_default(),
                published_at: ctx.now,
                bridge_threads: old
                    .as_ref()
                    .map(|p| p.bridge_threads.clone())
                    .unwrap_or_default(),
            };
            let id = queue_projection(ctx, record.main_thread, &projection)?;
            let mut known = Refusals::of(ctx, space)?;
            known.asked = projection.cg;
            ctx.tx.put(REFUSALS, space.as_bytes(), &known)?;
            Ok(id)
        })
        .await
    }
    /// Assemble an export of selected messages into an existing, independently keyed MLS
    /// space. Populate that space by ordinary invitation/consent first. The exact plan must
    /// be the arguments of an approved `cross-post` or `fork` request run through EffectRunner.
    pub async fn export_system(&self, selection: ExportSelection) -> Result<ExportSystem> {
        let plan = selection.clone();
        let (expiry, host_operated) = self
            .run_changed(move |ctx| {
                let (_, manifest) = prepare(ctx, &plan, false, false)?;
                Ok((
                    manifest
                        .retention
                        .ceiling()
                        .map(|c| ctx.now.saturating_add(c)),
                    manifest.host_operated,
                ))
            })
            .await?;
        Ok(ExportSystem {
            endpoint: self.clone(),
            target: format!("ratatoskr:space/{}", selection.destination),
            selection,
            expiry,
            host_operated,
            attachments: Vec::new(),
        })
    }
    /// Authenticated manifest for a received managed derivative. Payload bytes remain inside
    /// the ordinary retention-gated body/dispatch interfaces.
    pub async fn projection_manifest(
        &self,
        message: MessageRef,
    ) -> Result<Signed<ProjectionManifest>> {
        self.run_changed(move |ctx| match held_manifest(ctx, message) {
            Err(SdkError::Outcome(outcome)) => Ok(Err(outcome)),
            manifest => manifest.map(Ok),
        })
        .await?
        .map_err(SdkError::Outcome)
    }
}

/// The authenticated manifest of a managed derivative this endpoint holds and may still read.
pub(crate) fn held_manifest(
    ctx: &Ctx<'_>,
    message: MessageRef,
) -> Result<Signed<ProjectionManifest>> {
    crate::dispatch::retention_gate(ctx, message)?.map_err(SdkError::Outcome)?;
    let manifest: Signed<ProjectionManifest> = ctx
        .tx
        .get(MANIFEST, &seq_key(message.space, message.seq))?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let signer = crate::evidence::historical_signer(ctx, manifest.statement.projector, &manifest);
    let signer = crate::receive::verdict(signer)?
        .map_err(|_| crate::store::corrupt("projection manifest signer"))?;
    manifest
        .verify(&signer)
        .map_err(|_| crate::store::corrupt("projection manifest"))?;
    Ok(manifest)
}

fn check_selection(plan: &ExportSelection) -> Result<()> {
    if (plan.separate_export && plan.projection)
        || plan.sources.is_empty()
        || plan.sources.len() > 64
        || plan.selection_rule.len() > 1024
        || plan.audience.len() > 1024
    {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}

/// Both broad fork rights and destination-specific grants obey the device floors (§12.6).
pub(crate) fn export_floor(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    project: bool,
    declassify: bool,
) -> Result<()> {
    let me = ctx.principal()?;
    let device = ctx.inner.device;
    let mut rights = BTreeSet::new();
    if project {
        rights.insert(rtk_policy::Right::new("project")?);
    }
    if declassify {
        rights.insert(rtk_policy::Right::new("declassify")?);
    }
    if record.policy.kind == crate::SpaceKind::Group {
        crate::posture::floor(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            &record.policy.policy,
            me,
            device,
            &rights,
        )?;
    }
    if let Some(rules) = record.policy.rules(me) {
        let member = crate::authority::device_member(ctx, me, device, &rules)?.unwrap_or_default();
        if !rules.minimums.permits(&rights, &member) {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Disclosure,
                "export device below source enforcement minimum",
                project = project,
                declassify = declassify
            );
            return Err(Outcome::PolicyDenied.into());
        }
    }
    Ok(())
}

/// Apply the owning delivery machine's complete §6.6 weakening test to authenticated inputs.
/// Planning a new fork and releasing its copies use exactly the same decision.
pub(crate) fn requires_declassification(
    ctx: &mut Ctx<'_>,
    sources: &[MessageRef],
    destination: &crate::SpacePolicy,
    destination_space: SpaceId,
    destination_label: rtk_types::ConfidentialityLabel,
    audience: &BTreeSet<PrincipalId>,
) -> Result<bool> {
    let mut weaker = false;
    for source in sources {
        crate::dispatch::retention_gate(ctx, *source)?.map_err(SdkError::Outcome)?;
        let held = crate::receive::message(ctx.tx, source.space, source.seq)?
            .filter(|held| held.reference() == *source)
            .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
        let body = crate::receive::held_body(ctx.tx, &held)?;
        let record = crate::space::load(ctx.tx, source.space)?;
        let info = crate::space::info(ctx, source.space)?;
        let class = crate::space_management::source_class(ctx.tx, &record, &held)?;
        let plan = rtk_delivery::cross_post_decision(&rtk_delivery::DerivationInput {
            source_space: source.space,
            target_space: destination_space,
            source_label: info.label,
            target_label: destination_label,
            source_visibility: record.policy.policy.discoverability,
            target_visibility: destination.policy.discoverability,
            source_locked: matches!(
                record.policy.kind,
                crate::SpaceKind::Solo | crate::SpaceKind::Direct { .. }
            ),
            outside_group: audience
                .iter()
                .any(|principal| !info.members.contains(principal)),
            secret_object: matches!(body.payload, Payload::Secret(_)),
            target_retention: destination.envelope()?.retention,
            sources: vec![(
                *source,
                rtk_delivery::TaintLineage {
                    trust_floor: crate::lineage::floor(ctx, &held, &body)?,
                    derived_from: body.lineage.derived_from,
                    retention: class.retention,
                    burn: class.burn.triggers,
                },
            )],
            // The caller checks authorization, consent and burn before releasing a copy;
            // this invocation determines whether the complete declassification path is needed.
            consent: Ok(()),
            burn: Ok(()),
            declassify: Ok(()),
        })?;
        weaker |= plan.requires_declassification();
    }
    Ok(weaker)
}

/// §7.10. The first pass rolls back any transaction that would expose something.
/// Only the exact disclosures acknowledged between passes can commit on recheck.
#[derive(Default)]
pub(crate) struct Disclosures {
    prepared: Vec<(rtk_proto::AttemptEvent, rtk_crypto::EffectKey)>,
    acknowledged:
        Option<std::collections::VecDeque<(rtk_proto::AttemptEvent, rtk_crypto::EffectKey)>>,
}

pub(crate) struct DisclosureStep {
    pub ledger_id: rtk_proto::LedgerId,
    pub time: Timestamp,
    pub key: rtk_crypto::EffectKey,
    expected: Option<rtk_proto::AttemptEvent>,
}

impl DisclosureStep {
    pub fn begin(ctx: &mut Ctx<'_>) -> Result<Self> {
        let prior = ctx
            .disclosures
            .acknowledged
            .as_mut()
            .map(|events| events.pop_front().ok_or(Outcome::PolicyInputStale))
            .transpose()?;
        let (ledger_id, time, key, expected) = match prior {
            Some((event, key)) => {
                let d = &event.disclosure().ok_or(Outcome::Malformed)?.statement;
                (d.ledger_id, d.time, key, Some(event))
            }
            None => (
                rtk_proto::LedgerId::from_bytes(ctx.random()),
                ctx.now,
                rtk_crypto::EffectKey::generate(ctx.rng),
                None,
            ),
        };
        Ok(Self {
            ledger_id,
            time,
            key,
            expected,
        })
    }

    pub fn finish(self, ctx: &mut Ctx<'_>, event: &rtk_proto::AttemptEvent) -> Result<()> {
        if let Some(expected) = self.expected {
            if event != &expected {
                return Err(Outcome::PolicyInputStale.into());
            }
        } else {
            ctx.disclosures.prepared.push((event.clone(), self.key));
        }
        Ok(())
    }
}

impl Endpoint {
    pub(crate) async fn run_disclosing<T, F>(&self, apply: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Ctx<'_>) -> Result<T> + Clone + Send + 'static,
    {
        let check = apply.clone();
        let prepared = self
            .run(move |ctx| {
                if ctx.preview.is_some() {
                    return Err(Outcome::PolicyDenied.into());
                }
                ctx.tx.raw().execute_batch("SAVEPOINT disclosure_check")?;
                let value = check(ctx)?;
                if ctx.disclosures.prepared.is_empty() {
                    ctx.tx.raw().execute_batch("RELEASE disclosure_check")?;
                    return Ok(Ok(value));
                }
                ctx.tx
                    .raw()
                    .execute_batch("ROLLBACK TO disclosure_check; RELEASE disclosure_check")?;
                Ok(Err(std::mem::take(&mut ctx.disclosures.prepared)))
            })
            .await?;
        let events = match prepared {
            Ok(value) => return Ok(value),
            Err(events) => events,
        };
        for (event, _) in &events {
            self.journal_disclosure(event.clone()).await?;
        }
        self.run(move |ctx| {
            ctx.disclosures.acknowledged = Some(events.into());
            let value = apply(ctx)?;
            if ctx
                .disclosures
                .acknowledged
                .as_ref()
                .is_some_and(|events| !events.is_empty())
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            Ok(value)
        })
        .await
    }

    pub(crate) async fn change_disclosing<T, F>(&self, apply: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Ctx<'_>) -> Result<T> + Clone + Send + 'static,
    {
        let result = self.run_disclosing(apply).await;
        self.notify();
        result
    }
}

/// What an endpoint discloses by an E1 step of its own, with no request behind it.
pub(crate) struct LocalDisclosure {
    pub space: SpaceId,
    pub path: DisclosurePath,
    pub recipient_class: RecipientClass,
    pub host_operated: bool,
    pub expiry: Option<rtk_types::Timestamp>,
    pub operation: &'static str,
}

/// Record such a disclosure in the space's ledger, with its signed attempt, in the caller's
/// transaction, and queue the control that shows it to the space (§7.10): the entry commits with
/// the step it discloses, never after it.
pub(crate) fn disclose_locally<A: serde::Serialize, T: serde::Serialize>(
    ctx: &mut Ctx<'_>,
    disclosure: LocalDisclosure,
    args: &A,
    target: &T,
) -> Result<OutboxId> {
    disclose_object_locally(ctx, disclosure, DisclosedObject::Space, args, target)
}

pub(crate) fn disclose_object_locally<A: serde::Serialize, T: serde::Serialize>(
    ctx: &mut Ctx<'_>,
    disclosure: LocalDisclosure,
    object: DisclosedObject,
    args: &A,
    target: &T,
) -> Result<OutboxId> {
    let space = disclosure.space;
    let step = DisclosureStep::begin(ctx)?;
    let ledger_id = step.ledger_id;
    let time = step.time;
    let (request, attempt_id) =
        rtk_proto::AttemptEvent::disclosure_ids(space, ctx.inner.device, ledger_id)?;
    let intent = Signed::sign(
        rtk_proto::DisclosureIntent {
            webhook: None,
            ledger_id,
            attempt_id,
            space,
            object,
            path: disclosure.path,
            recipient_class: disclosure.recipient_class,
            host_operated: disclosure.host_operated,
            actor: ctx.inner.device,
            time,
            expiry: disclosure.expiry,
        },
        ctx.inner.keys().signing(),
    )?;
    let effect = rtk_crypto::effect_id(&space, &request, &rtk_codec::to_vec(target)?);
    let attempt = Signed::sign(
        rtk_proto::AttemptRecord {
            attempt_id: intent.statement.attempt_id,
            effect_id: effect,
            request_id: request,
            claim_generation: rtk_types::Generation(0),
            effect_class: rtk_types::EffectClass::E1,
            executor: ctx.inner.device,
            time,
            disclosure_ref: Some(intent.statement.ledger_id),
            args_commitment: rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
                &step.key,
                disclosure.operation,
                args,
                target,
                &effect,
            )?),
        },
        ctx.inner.keys().signing(),
    )?;
    let event = rtk_proto::AttemptEvent::new(attempt, Some(intent), Default::default())?;
    crate::effect::record_disclosure(ctx, event.disclosure().ok_or(Outcome::Malformed)?)?;
    crate::label_state::record_event(
        ctx,
        space,
        &rtk_proto::EvidenceEvent::Attempt(Box::new(event.clone())),
    )?;
    step.finish(ctx, &event)?;
    let thread = crate::space::load(ctx.tx, space)?.main_thread;
    crate::outbox::queue(
        ctx,
        Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: crate::effect::DISCLOSURE_CONTROL.into(),
                body: rtk_codec::to_vec(&event)?,
            }),
        ),
    )
}

/// A projection is a destination even when it does not weaken the source label (§7.9).
fn declare_projection(
    ctx: &mut Ctx<'_>,
    source: SpaceId,
    destination: SpaceId,
    id: OutboxId,
) -> Result<()> {
    use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
    let mut target = Destination {
        id: DestinationId([0; 16]),
        name: format!("projection to {destination}"),
        kind: DestinationKind::Projection { space: destination },
        // The projecting device re-encrypts locally. The manifest and the ledger
        // separately account for the host's access to the destination group.
        placement: Placement::EndpointLocal,
    };
    target.id = target
        .expected_id()
        .map_err(|error| SdkError::from(error.outcome()))?;
    let key = target.id;
    let publication = crate::gateway_inventory::edit_destination(ctx, source, target, true)?;
    ctx.tx
        .put(PROJECTION_DECLARATION, &id.0, &(source, key, publication))?;
    rtk_env::log::note!(
        Change,
        rtk_env::log::Step::Disclosure,
        "projection awaiting source declaration",
        from = false,
        to = true,
        publication_queued = publication.is_some()
    );
    Ok(())
}

pub(crate) const PROJECTION_DECLARATION: &str = "projection-declaration";
pub(crate) type Declaration = (
    SpaceId,
    rtk_labels::inventory::DestinationId,
    Option<OutboxId>,
);

pub(crate) fn seed_fork(
    ctx: &mut Ctx<'_>,
    sources: Vec<MessageRef>,
    destination: SpaceId,
) -> Result<OutboxId> {
    let thread = crate::space::load(ctx.tx, destination)?.main_thread;
    let mut groups = std::collections::BTreeMap::<SpaceId, Vec<MessageRef>>::new();
    for source in sources {
        groups.entry(source.space).or_default().push(source);
    }
    let mut last = None;
    for (source, sources) in groups {
        let plan = ExportSelection {
            separate_export: false,
            sources,
            destination,
            thread,
            selection_rule: "explicit immutable source selection".into(),
            audience: BTreeSet::from([ctx.principal()?]),
            projection: true,
        };
        ctx.tx.put(
            "fork-source-selection",
            &rtk_codec::to_vec(&(destination, source))?,
            &plan,
        )?;
        last = Some(queue_seed(ctx, plan, true)?);
    }
    last.ok_or_else(|| Outcome::Malformed.into())
}

/// Admission widens the audience. Only a scoped grant over that exact roster permits a
/// fresh copy (§7.9, §13.5). Never give a newcomer the keys of a previous epoch.
pub(crate) fn projection_guest(
    ctx: &mut Ctx<'_>,
    link: rtk_types::LinkId,
    candidate: Option<&rtk_proto::DeviceCertificate>,
) -> Result<()> {
    let Some(mut plan) = crate::links::projection_seed(ctx, link)? else {
        return Ok(());
    };
    plan.audience = crate::space::roster(ctx, plan.destination)?
        .into_iter()
        .map(|device| device.principal)
        .collect();
    if let Some(guest) = candidate {
        plan.audience.insert(guest.principal);
        prepare_for(ctx, &plan, true, false, Some(guest))?;
    } else {
        queue_seed(ctx, plan, false)?;
    }
    Ok(())
}

fn queue_seed(ctx: &mut Ctx<'_>, plan: ExportSelection, new_fork: bool) -> Result<OutboxId> {
    let source = plan.sources.first().ok_or(Outcome::Malformed)?.space;
    let destination = plan.destination;
    let thread = plan.thread;
    let (payloads, manifest) = prepare(ctx, &plan, true, new_fork)?;
    let has_attachments = !manifest.attachments.is_empty();
    let carrier = {
        // This E1 projection queues local state atomically. Its actual signed attempt
        // and intent commit before any queued ciphertext can leave for the other group.
        let expiry = if manifest.host_operated {
            None
        } else {
            // A retry must bind the same expiry to the acknowledged disclosure.
            let start = ctx
                .disclosures
                .acknowledged
                .as_ref()
                .and_then(|events| events.front())
                .map_or(ctx.now, |(event, _)| event.record().statement.time);
            manifest
                .retention
                .ceiling()
                .map(|ceiling| start.saturating_add(ceiling))
        };
        disclose_object_locally(
            ctx,
            LocalDisclosure {
                space: source,
                path: DisclosurePath::Projection,
                recipient_class: RecipientClass::NamedSink,
                host_operated: manifest.host_operated,
                expiry,
                operation: "projection",
            },
            match plan.sources.as_slice() {
                [one] => DisclosedObject::Message(*one),
                _ => DisclosedObject::Space,
            },
            &plan,
            &destination,
        )?
    };
    let burn = manifest.burn.clone();
    let binding = manifest.binding.ok_or(Outcome::Malformed)?;
    let event = rtk_types::RequestId::from_bytes(ctx.random()).to_string();
    let copy = carry(ctx, manifest, payloads, source, event)?;
    let mut compose = Compose::new(destination, thread, Payload::External(copy));
    bind_burn(binding, &mut compose, &plan.sources)?;
    compose.inherit(burn);
    let id = crate::outbox::queue(ctx, compose)?;
    if has_attachments {
        // The draft cannot be encrypted or sent until its independently keyed blobs
        // exist in the destination. This hold survives publication and process restart.
        ctx.tx
            .put(HELD_FILES, &held_files_key(destination, id), &id)?;
    }
    ctx.tx.put("fork-disclosure-carrier", &id.0, &carrier)?;
    declare_projection(ctx, source, destination, id)?;
    for source in &plan.sources {
        track_draft(ctx, id, *source)?;
    }
    Ok(id)
}

// Two drafts can have identical public statements, including the timestamp.
// Their distinct event IDs survive attachment preparation and restart.
fn unnamed_key(space: SpaceId, statement: &ProjectionManifest, event: &str) -> Result<Vec<u8>> {
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.copy-provenance", &(event, statement))?;
    Ok([space.as_bytes().as_slice(), &digest].concat())
}

/// The signature on the copy itself, including its content commitment, grants
/// permission for this one conditional deletion. The original selection remains sealed.
fn bind_burn(
    binding: rtk_proto::ProjectionBinding,
    compose: &mut Compose,
    sources: &[MessageRef],
) -> Result<()> {
    let grant = binding.grant(sources)?;
    compose.state_change = Some((
        rtk_proto::StateChange::FollowBurn { grant },
        rtk_types::Generation(0),
    ));
    compose.derived_from.extend(sources.iter().copied());
    Ok(())
}

/// The payload of a copy. Everyone may read one in a transparent space (§6.2), so there it says
/// neither where it came from nor who is in the space; [`tell_members`] does.
fn carry(
    ctx: &Ctx<'_>,
    manifest: ProjectionManifest,
    payloads: Vec<Payload>,
    source: SpaceId,
    event_id: String,
) -> Result<ExternalPayload> {
    let destination = manifest.selection.destination;
    let signer = ctx.inner.keys();
    let open = crate::space::load(ctx.tx, destination)?
        .group
        .is_transparent();
    let (source, manifest) = if open {
        let shown = manifest.without_source();
        let full = Signed::sign(manifest, signer.signing())?;
        ctx.tx.put(
            PROVENANCE,
            &unnamed_key(destination, &shown, &event_id)?,
            &full,
        )?;
        (rtk_delivery::UNNAMED_SOURCE.to_owned(), shown)
    } else {
        (format!("ratatoskr:space/{source}"), manifest)
    };
    let content = DerivedContent {
        manifest: Signed::sign(manifest, signer.signing())?,
        payloads,
    };
    Ok(ExternalPayload {
        source,
        event_id,
        content: rtk_codec::to_vec(&content)?,
        received_at: ctx.now,
    })
}

/// The statement of a copy this endpoint makes, with its source.
fn full_statement(
    ctx: &Ctx<'_>,
    content: &DerivedContent,
    event: &str,
) -> Result<Signed<ProjectionManifest>> {
    let statement = &content.manifest.statement;
    if !statement.is_without_source() {
        return Ok(content.manifest.clone());
    }
    ctx.tx
        .get(
            PROVENANCE,
            &unnamed_key(statement.selection.destination, statement, event)?,
        )?
        .ok_or(SdkError::Outcome(Outcome::DependencyMissing))
}

/// Forget the source of a copy this device will not send.
pub(crate) fn forget_draft(tx: &crate::store::Tx<'_>, body: &SealedBody) -> Result<()> {
    let Some((content, event)) = unnamed(body)? else {
        return Ok(());
    };
    let statement = &content.manifest.statement;
    tx.delete(
        PROVENANCE,
        &unnamed_key(statement.selection.destination, statement, event)?,
    )
}

/// The content of a copy that does not say where it came from.
fn unnamed(body: &SealedBody) -> Result<Option<(DerivedContent, &str)>> {
    match &body.payload {
        Payload::External(value) if value.source == rtk_delivery::UNNAMED_SOURCE => Ok(Some((
            DerivedContent::decode(&value.content)?,
            &value.event_id,
        ))),
        _ => Ok(None),
    }
}

/// What the members are told about a copy that is not in it.
#[derive(Serialize, Deserialize)]
struct Provenance {
    copy: MessageRef,
    statement: Signed<ProjectionManifest>,
}

/// This device's copy was sequenced: tell the members what it does not say itself. The note is
/// queued only now, so there is none about a copy that was never sent, and it ends with the copy
/// at the latest: it carries the same limits, and burns with it at everyone who holds it
/// ([`receive_provenance`]).
pub(crate) fn tell_members(ctx: &mut Ctx<'_>, copy: MessageRef, body: &SealedBody) -> Result<()> {
    let Some((content, event)) = unnamed(body)? else {
        return Ok(());
    };
    let key = unnamed_key(copy.space, &content.manifest.statement, event)?;
    let Some(statement) = ctx.tx.get::<Signed<ProjectionManifest>>(PROVENANCE, &key)? else {
        return Ok(());
    };
    attribute(ctx, copy, copy, &statement)?;
    ctx.tx.delete(PROVENANCE, &key)?;
    let held = crate::receive::held(ctx.tx, copy)?;
    let record = crate::space::load(ctx.tx, copy.space)?;
    let (burn, retention) = crate::ops::limits_of(ctx, &record, &held)?;
    let thread = statement.statement.selection.thread;
    let mut compose = Compose::new(
        copy.space,
        thread,
        Payload::Control(ControlPayload::Domain {
            name: PROVENANCE_CONTROL.into(),
            body: rtk_codec::to_vec(&Provenance { copy, statement })?,
        }),
    );
    compose.inherit(burn);
    compose.retention = Some(retention);
    let id = crate::outbox::queue(ctx, compose)?;
    track_draft(ctx, id, copy)
}

/// Take what a member says, in `note`, about the source of its copy. A copy that burned has no
/// source any more, and the note is refused with it.
pub(crate) fn receive_provenance(
    ctx: &mut Ctx<'_>,
    note: MessageRef,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let Provenance { copy, statement } = rtk_codec::from_slice(bytes)?;
    let full = &statement.statement;
    check_selection(&full.selection)?;
    statement.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        sender,
        full.projector,
    )?)?;
    if copy.space != note.space || full.selection.destination != note.space {
        return Err(Outcome::TargetMismatch.into());
    }
    let held = crate::receive::message(ctx.tx, copy.space, copy.seq)?
        .filter(|held| held.reference() == copy)
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    if !held.has_content() || crate::facts::burn_notice(ctx.tx, copy.space, copy.seq)?.is_some() {
        return Err(Outcome::TargetBurned.into());
    }
    let body = crate::receive::held_body(ctx.tx, &held)?;
    if unnamed(&body)?.is_none_or(|(shown, _)| shown.manifest.statement != full.without_source()) {
        return Err(Outcome::TargetMismatch.into());
    }
    attribute(ctx, copy, note, &statement)?;
    record_copy(ctx, copy, note)
}

/// Record where the copy at `reference` came from.
fn attribute(
    ctx: &mut Ctx<'_>,
    reference: MessageRef,
    arrival: MessageRef,
    manifest: &Signed<ProjectionManifest>,
) -> Result<()> {
    let sources = &manifest.statement.selection.sources;
    let key = seq_key(reference.space, reference.seq);
    let header = crate::receive::held(ctx.tx, reference)?.header.statement;
    if manifest.statement.selection.separate_export {
        if !manifest.statement.declassified
            || manifest.statement.selection.projection
            || manifest.statement.binding.is_some()
            || header.claimed_state_change.is_some()
        {
            return Err(Outcome::Malformed.into());
        }
        return ctx.tx.put(MANIFEST, &key, manifest);
    }
    if !matches!(
        header.claimed_state_change,
        Some(rtk_proto::StateChange::FollowBurn { .. })
    ) {
        return Err(Outcome::Malformed.into());
    }
    if !sources.is_empty() {
        let binding = manifest.statement.binding.ok_or(Outcome::Malformed)?;
        let condition = binding.grant(sources).map_err(|_| Outcome::Malformed)?;
        rtk_proto::ProjectionEnd::check_grant(&header, condition)
            .map_err(|_| Outcome::Malformed)?;
    } else if manifest.statement.binding.is_some() {
        return Err(Outcome::Malformed.into());
    } else {
        // Until the sealed provenance arrives no reader can check this grant.
        ctx.tx.put(UNCONFIRMED, &key, &())?;
    }
    if attribute_sources(ctx, reference, sources)? {
        ctx.tx
            .put(LATE, &seq_key(arrival.space, arrival.seq), &reference)?;
    }
    if !sources.is_empty() {
        // Routing metadata survives a local deletion. A device that never
        // held the original can still get the one permitted answer.
        let binding = manifest.statement.binding.ok_or(Outcome::Malformed)?;
        if !ctx.tx.exists(WATCH, &key)? && !ctx.tx.exists(VERIFIED, &key)? {
            let copy = ProjectionCopy {
                message: reference,
                sources: sources.clone(),
            };
            ctx.tx.put(WATCH, &key, &(copy, binding))?;
            // A shared host sees both deliveries and the original references
            // in a query. Spread the first check independently per reader.
            let delay = DurationMs::from_millis(5_000 + u64::from_be_bytes(ctx.random()) % 55_000);
            check_at(ctx.tx, &key, ctx.now.saturating_add(delay))?;
        }
    }
    ctx.tx.put(MANIFEST, &key, manifest)
}

/// Record the messages in `sources` that the copy at `reference`, in another space, was made from.
/// Whether one of them burned for everybody already; then the burn of the copy is asked for.
fn attribute_sources(ctx: &Ctx<'_>, reference: MessageRef, sources: &[MessageRef]) -> Result<bool> {
    let mut burned = false;
    for source in sources {
        record_copy(ctx, *source, reference)?;
        // The source's space may have caught up first.
        if crate::facts::proven(ctx.tx, *source)? {
            ask_burn(ctx, reference)?;
            burned = true;
        }
    }
    if let Some(first) = sources.first() {
        let key = [
            first.space.as_bytes().to_vec(),
            seq_key(reference.space, reference.seq),
        ]
        .concat();
        ctx.tx.put(
            "projection-inventory",
            &key,
            &ProjectionCopy {
                message: reference,
                sources: sources.to_vec(),
            },
        )?;
    }
    Ok(burned)
}

/// The managed copy that this device queued as `id` was sequenced as `copy` after its content went
/// with a source, `made_of`. The others may still read it, so what burns the source has to find it
/// (§8.5, §8.8). A text that only names its sources is not such a copy.
pub(crate) fn copy_without_words(
    ctx: &Ctx<'_>,
    id: OutboxId,
    copy: MessageRef,
    made_of: BTreeSet<MessageRef>,
) -> Result<()> {
    let mut elsewhere = Vec::new();
    for source in made_of {
        if !ctx.tx.exists(SOURCE, &draft_key(id, source))? {
            continue;
        }
        if source.space == copy.space {
            record_copy(ctx, source, copy)?;
        } else {
            elsewhere.push(source);
        }
    }
    attribute_sources(ctx, copy, &elsewhere).map(drop)
}

fn draft_key(id: OutboxId, source: MessageRef) -> Vec<u8> {
    let mut key = seq_key(source.space, source.seq);
    key.extend_from_slice(&id.0);
    key
}

fn prepare(
    ctx: &mut Ctx<'_>,
    plan: &ExportSelection,
    with_attachments: bool,
    new_fork: bool,
) -> Result<(Vec<Payload>, ProjectionManifest)> {
    prepare_for(ctx, plan, with_attachments, new_fork, None)
}

/// Whether the host of either space would read a copy in `dest` (§3.4, §3.5): the space is
/// transparent, a browser the host serves reads there, or a gateway, bridge or other operated
/// service does that the host runs. One that declares no operator of its own counts as the host's.
fn host_reads(
    ctx: &Ctx<'_>,
    source: &crate::space::SpaceRecord,
    dest: &crate::space::SpaceRecord,
    members: &[rtk_proto::DeviceCertificate],
) -> Result<bool> {
    if dest.group.is_transparent()
        || members
            .iter()
            .any(|m| m.client_class == rtk_types::ClientClass::HostTrusting)
    {
        return Ok(true);
    }
    let mut operated = members
        .iter()
        .filter_map(|m| match &m.key_custody {
            rtk_types::KeyCustody::OperatedBy(party) => Some((m.principal, m.device, party)),
            _ => None,
        })
        .peekable();
    if operated.peek().is_none() {
        return Ok(false);
    }
    let mut hosts = crate::label_state::host_parties(ctx, source.space, &source.policy)?;
    hosts.extend(crate::label_state::host_parties(
        ctx,
        dest.space,
        &dest.policy,
    )?);
    let declared = crate::egress::declarations(ctx, dest.space)?;
    Ok(operated.any(|(principal, device, party)| {
        hosts.contains(party)
            || declared
                .iter()
                .map(rtk_labels::inventory::SequencedDeclaration::declaration)
                .find(|d| (d.member, d.device) == (principal, device))
                .is_none_or(|d| {
                    let destinations = &d.destinations;
                    destinations.is_empty()
                        || destinations
                            .iter()
                            .any(|d| d.placement.host_operated(&hosts))
                })
    }))
}

fn prepare_for(
    ctx: &mut Ctx<'_>,
    plan: &ExportSelection,
    with_attachments: bool,
    new_fork: bool,
    candidate: Option<&rtk_proto::DeviceCertificate>,
) -> Result<(Vec<Payload>, ProjectionManifest)> {
    check_selection(plan)?;
    let source = plan.sources[0].space;
    if source == plan.destination || plan.sources.iter().any(|m| m.space != source) {
        return Err(Outcome::TargetMismatch.into());
    }
    crate::recovery_evidence::require_ready(ctx)?;
    crate::facts::require_fresh_in(ctx, source)?;
    let record = crate::space::load(ctx.tx, source)?;
    let dest = crate::space::load(ctx.tx, plan.destination)?;
    crate::space::require_sendable(&record)?;
    crate::space::require_sendable(&dest)?;
    let me = ctx.principal()?;
    if record.policy.rules(me).is_some_and(|rules| {
        rules.revoked
            || rules.restrictions.pause_dispatch
            || rules.restrictions.stop_execution
            || rules
                .restrictions
                .denied_operations
                .contains(if plan.projection {
                    "fork"
                } else {
                    "cross-post"
                })
    }) {
        return Err(Outcome::PolicyDenied.into());
    }
    let destination_label = crate::space::info(ctx, plan.destination)?.label;
    let weaker = requires_declassification(
        ctx,
        &plan.sources,
        &dest.policy,
        plan.destination,
        destination_label,
        &plan.audience,
    )?;
    export_floor(ctx, &record, plan.projection, !new_fork || weaker)?;
    let mut members = crate::space::roster(ctx, plan.destination)?;
    members.extend(candidate.cloned());
    let audience: BTreeSet<_> = members.iter().map(|m| m.principal).collect();
    if audience != plan.audience {
        return Err(Outcome::PolicyInputStale.into());
    }
    let open = dest.group.is_transparent();
    let host_operated = host_reads(ctx, &record, &dest, &members)?;
    if host_operated {
        crate::space::host_export_gate(ctx, &record)?;
    }
    let mut classes = Vec::new();
    let mut payloads = Vec::new();
    let mut total = 0usize;
    let mut attachment_count = 0usize;
    let mut attachments = Vec::new();
    for reference in &plan.sources {
        if let Err(outcome) = crate::dispatch::retention_gate(ctx, *reference)? {
            return Err(outcome.into());
        }
        let held = crate::receive::message(ctx.tx, source, reference.seq)?
            .filter(|m| m.reference() == *reference && m.has_content())
            .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
        // A copy would be this device's own message, readable without end: a message whose views
        // are counted is copied only by the device that wrote it (§8.4).
        if crate::dispatch::views_limited(&held) {
            return Err(Outcome::PolicyDenied.into());
        }
        let permits = |right: &str| {
            if record.policy.rules(me).is_some_and(|rules| {
                rules
                    .restrictions
                    .denied_rights
                    .iter()
                    .any(|denied| denied.as_str() == right || denied.as_str() == "*")
            }) {
                return false;
            }
            if new_fork
                && plan.audience == BTreeSet::from([me])
                && record.policy.holds_at(me, right, ctx.now)
            {
                return true;
            }
            record.policy.rules(me).is_some_and(|rules| {
                !rules.revoked
                    && !rules.restrictions.pause_dispatch
                    && !rules.restrictions.stop_execution
                    && !rules
                        .restrictions
                        .denied_operations
                        .contains(if plan.projection {
                            "fork"
                        } else {
                            "cross-post"
                        })
                    && rules.export_grants.iter().any(|grant| {
                        grant.right.as_str() == right
                            && grant
                                .source_thread
                                .is_none_or(|thread| thread == held.header.statement.thread)
                            && grant.destination == plan.destination
                            && grant.audience == plan.audience
                            && grant.issued_at <= ctx.now
                            && ctx.now < grant.expiry
                    })
            })
        };
        // Exporting into an existing space still needs its destination/audience-scoped
        // grant, including when labels happen to match (§6.6, §7.9).
        if ((!new_fork || weaker) && !permits("declassify"))
            || (plan.projection && !permits("project"))
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if !new_fork || weaker {
            crate::identity_journal::require_high_risk(ctx)?;
        }
        let bytes = crate::receive::held_plaintext(ctx.tx, &held)?;
        total = total
            .checked_add(bytes.len())
            .ok_or(SdkError::Outcome(Outcome::Overloaded))?;
        if total > 4 * 1024 * 1024 {
            return Err(Outcome::Overloaded.into());
        }
        let body = crate::store::stored_body(&bytes)?;
        // Copy eligibility is independent of transparent framing. A register
        // write stays sealed even when copied. Only the summary control is prose.
        let summary = matches!(&body.payload, Payload::Control(ControlPayload::Domain { name, .. })
            if name == rtk_delivery::SUMMARY_CONTROL);
        if !summary
            && matches!(
                held.header.statement.kind,
                rtk_types::Kind::Control | rtk_types::Kind::Checkpoint | rtk_types::Kind::Secret
            )
        {
            return Err(Outcome::PolicyDenied.into());
        }
        // Blob adapters re-key attachments before composition; never copy their space keys.
        if body
            .first_file_end(held.annotation.statement.delivered_at)
            .is_some_and(|end| end <= ctx.clock)
        {
            return Err(Outcome::TargetBurned.into());
        }
        if !body.attachments.is_empty() && held.header.statement.burn_class.is_per_principal() {
            return Err(Outcome::PolicyDenied.into());
        }
        if !with_attachments && !body.attachments.is_empty() {
            return Err(Outcome::CapabilityAbsent.into());
        }
        attachment_count += body.attachments.len();
        if attachment_count > 64 {
            return Err(Outcome::Malformed.into());
        }
        attachments.extend(body.attachments.iter().map(|a| {
            let mut info = crate::AttachmentInfo::of(a);
            info.expires_at = a.deadline(held.annotation.statement.delivered_at);
            info
        }));
        author_consent(
            ctx,
            *reference,
            held.sender,
            &body,
            if plan.projection {
                rtk_policy::DerivativeKind::Project
            } else {
                rtk_policy::DerivativeKind::CrossPost
            },
        )?;
        classes.push(crate::space_management::source_class(
            ctx.tx, &record, &held,
        )?);
        // In the open a copy is its words. What else a payload holds names its space's messages and
        // people.
        payloads.push(if open {
            let words = rtk_delivery::copied_text(&[body.payload])?;
            Payload::Text(rtk_proto::TextPayload {
                text: words.ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
                supersedes: None,
            })
        } else {
            body.payload
        });
    }
    let at = rtk_retention::derivatives::made_at(&classes, ctx.now);
    let (triggers, retention) = if plan.separate_export {
        let envelope = crate::space_management::thread_envelope(ctx.tx, &dest, plan.thread)?;
        (rtk_types::BurnClass::default(), envelope.retention)
    } else {
        rtk_retention::derivatives::inherit(&classes, at)?
    };
    if retention
        .ceiling()
        .is_some_and(|c| dest.policy.retention_floor > c)
    {
        return Err(Outcome::BurnConflictsRetentionFloor.into());
    }
    let mut inherited = triggers.triggers().to_vec();
    if let Some(ceiling) = retention.ceiling() {
        inherited.push(rtk_types::BurnTrigger::AtTime {
            at: at.saturating_add(ceiling),
        });
    }
    let burn = HeaderBurnClass {
        triggers: rtk_types::BurnClass::new(inherited),
        hide_until_floor: false,
    };
    rtk_retention::policy::check_send(&dest.policy.envelope()?, &burn, at)?;
    let binding = if plan.separate_export {
        None
    } else {
        Some(rtk_proto::ProjectionBinding {
            salt: ctx.random(),
            opening: ctx.random(),
            sequencer: crate::sequencer::key(ctx, source)?,
        })
    };
    let manifest = ProjectionManifest {
        binding,
        selection: plan.clone(),
        projector: ctx.inner.device,
        source_policy: record.policy.generation,
        destination_policy: dest.policy.generation,
        retention,
        burn,
        at: ctx.now,
        content_digest: rtk_proto::tagged_digest("ratatoskr.sdk.derivative-content", &payloads)?,
        attachments,
        declassified: weaker || plan.separate_export,
        host_operated,
        limitation: if plan.separate_export {
            "Separate export. Source expiry and burn do not erase this copy.".into()
        } else {
            "The projector is a declassification authority. Recipients cannot detect leaks of excluded source content.".into()
        },
    };
    Ok((payloads, manifest))
}

/// A concrete SDK-owned disclosure adapter. Its durable idempotency record and destination
/// message draft commit in the same endpoint transaction; retries never create another copy.
pub struct ExportSystem {
    endpoint: Endpoint,
    selection: ExportSelection,
    target: String,
    expiry: Option<Timestamp>,
    host_operated: bool,
    attachments: Vec<crate::PreparedAttachment>,
}
impl ExternalSystem for ExportSystem {
    fn declaration(&self) -> ExternalDeclaration {
        ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(3650),
            duplicate_tolerant: true,
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn disclosure(&self) -> Option<Disclosure> {
        Some(Disclosure {
            object: DisclosedObject::Space,
            path: if self.selection.projection {
                DisclosurePath::Projection
            } else {
                DisclosurePath::Snapshot
            },
            recipient_class: RecipientClass::NamedSink,
            host_operated: self.host_operated,
            expiry: self.expiry,
        })
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        let host_operated = self.host_operated;
        let attachments: Vec<_> = self
            .attachments
            .iter()
            .map(crate::attachment::copy_prepared)
            .collect();
        let plan = self.selection.clone();
        let target = self.target.clone();
        let permit = *permit;
        let op = op.to_owned();
        let args = args.to_vec();
        let result = self
            .endpoint
            .run_changed(move |ctx| {
                crate::effect::verify_local_permit(ctx, &permit, &op, &args, &target)?;
                if permit.space != plan.sources[0].space
                    || !matches!(op.as_str(), "cross-post" | "fork")
                    || rtk_codec::from_slice::<ExportSelection>(&args)? != plan
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(id) = ctx.tx.get::<OutboxId>(EXPORTED, &permit.ext_key.0)? {
                    return Ok(id);
                }
                // The selection was checked against the records this endpoint holds when the
                // system was made: a record that is gone now is a fault of its storage.
                for source in &plan.sources {
                    crate::receive::held(ctx.tx, *source)?;
                }
                ctx.tx.require::<crate::space::SpaceRecord>(
                    crate::store::kind::SPACE,
                    plan.destination.as_bytes(),
                    "destination space record",
                )?;
                let (payloads, mut manifest) = prepare(ctx, &plan, !attachments.is_empty(), false)?;
                if manifest.host_operated != host_operated {
                    return Err(Outcome::PolicyInputStale.into());
                }
                manifest.attachments = attachments.iter().map(|a| a.info()).collect();
                let retained = manifest.retention;
                let mut burn = manifest.burn.clone();
                let event = permit.effect.to_string();
                let binding = manifest.binding;
                let copy = carry(ctx, manifest, payloads, permit.space, event)?;
                let mut compose =
                    Compose::new(plan.destination, plan.thread, Payload::External(copy));
                compose.attachments = attachments;
                if plan.separate_export {
                    if op != "cross-post" || plan.projection {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    // This is a new object. Its signed manifest preserves provenance.
                    // Queued drafts still die with their sources before release.
                    rtk_env::log::note!(
                        Change,
                        rtk_env::log::Step::Disclosure,
                        "approved export follows destination lifetime",
                        from = false,
                        to = true,
                        sources = plan.sources.len()
                    );
                } else {
                    bind_burn(
                        binding.ok_or(Outcome::Malformed)?,
                        &mut compose,
                        &plan.sources,
                    )?;
                }
                compose.retention = Some(retained);
                // Retention ceilings become absolute inherited triggers so waiting in the outbox
                // cannot reset the source's lifetime.
                if let Some(ceiling) = retained.ceiling() {
                    let at = ctx.now.saturating_add(ceiling);
                    let mut triggers = burn.triggers.triggers().to_vec();
                    triggers.push(rtk_types::BurnTrigger::AtTime { at });
                    burn.triggers = rtk_types::BurnClass::new(triggers);
                }
                compose.inherit(burn);
                let id = crate::outbox::queue(ctx, compose)?;
                if plan.projection {
                    declare_projection(ctx, permit.space, plan.destination, id)?;
                }
                if plan.separate_export {
                    ctx.tx.put(SEPARATE_EXPORT, &id.0, &permit.effect)?;
                }
                ctx.tx.put(EXPORTED, &permit.ext_key.0, &id)?;
                for source in &plan.sources {
                    track_draft(ctx, id, *source)?;
                }
                Ok(id)
            })
            .await;
        match result {
            Ok(id) => CallResult::Done(ExternalResponse {
                status: Some(200),
                body: rtk_codec::to_vec(&id).unwrap_or_default(),
            }),
            Err(error) => CallResult::local_error(error),
        }
    }
    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        let key = permit.ext_key;
        match self
            .endpoint
            .run(move |ctx| ctx.tx.get::<OutboxId>(EXPORTED, &key.0))
            .await
        {
            Ok(Some(id)) => LookupAnswer::Found(ExternalResponse {
                status: Some(200),
                body: rtk_codec::to_vec(&id).unwrap_or_default(),
            }),
            Ok(None) => LookupAnswer::NotFound,
            Err(_) => LookupAnswer::Unknown,
        }
    }
}

pub(crate) fn record(
    ctx: &mut Ctx<'_>,
    reference: MessageRef,
    sender: PrincipalId,
    body: &SealedBody,
) -> Result<()> {
    if matches!(&body.payload, Payload::Control(ControlPayload::Domain { name, .. }) if name == crate::SUMMARY_CONTROL)
    {
        for source in &body.lineage.derived_from {
            record_copy(ctx, *source, reference)?;
        }
        return Ok(());
    }
    let Payload::External(value) = &body.payload else {
        return Ok(());
    };
    if !value.source.starts_with("ratatoskr:space/") {
        return Ok(());
    }
    let content: DerivedContent = rtk_codec::from_slice(&value.content)?;
    let manifest = &content.manifest.statement;
    let unnamed = manifest.is_without_source()
        && crate::space::load(ctx.tx, reference.space)?
            .group
            .is_transparent();
    if !unnamed {
        check_selection(&manifest.selection)?;
    }
    if manifest.attachments.len() > 64 || content.payloads.len() > 64 {
        return Err(Outcome::Malformed.into());
    }
    let key = crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        sender,
        manifest.projector,
    )?;
    content.manifest.verify(&key)?;
    if manifest.selection.destination != reference.space
        || manifest.content_digest
            != rtk_proto::tagged_digest("ratatoskr.sdk.derivative-content", &content.payloads)?
    {
        return Err(Outcome::TargetMismatch.into());
    }
    if !body
        .attachments
        .iter()
        .map(|a| a.sealed.ciphertext_hash)
        .eq(manifest.attachments.iter().map(|a| a.ciphertext_hash))
    {
        return Err(Outcome::Malformed.into());
    }
    attribute(ctx, reference, reference, &content.manifest)
}

/// What everybody last published in `space` about derivatives of their messages, each with the decision
/// that made it wider.
pub(crate) fn projections(ctx: &Ctx<'_>, space: SpaceId) -> Result<BTreeMap<PrincipalId, Proof>> {
    ctx.tx
        .scan::<rtk_policy::ConsentProjection>(CONSENT, &[])?
        .into_iter()
        .filter(|(_, held)| held.space == space)
        .map(|(_, held)| Ok((held.principal, snapshot(ctx, held)?)))
        .collect()
}

/// Hold `projections` in `space` and no other. Each decision is checked again by what this device has
/// read of its author's journal by now.
pub(crate) fn restore(
    ctx: &Ctx<'_>,
    space: SpaceId,
    projections: &BTreeMap<PrincipalId, Proof>,
) -> Result<()> {
    for &author in self::projections(ctx, space)?.keys() {
        ctx.tx
            .delete(CONSENT, &rtk_codec::to_vec(&(space, author))?)?;
        ctx.tx.delete(PROOFS, &proof_key(author, space))?;
    }
    for proof in projections.values() {
        inherit(ctx, proof)?;
    }
    Ok(())
}

/// Take from `p` what does not count here: every grant without a usable manifest, and of this
/// principal's own decision whatever its operator does not allow (§12.9).
fn limit(ctx: &Ctx<'_>, p: &mut rtk_policy::ConsentProjection) -> Result<()> {
    if !crate::consent::usable(ctx)? {
        withdraw_grants(p);
    }
    if p.principal == ctx.principal()? {
        p.value = p.value.min(ceiling(ctx)?);
    }
    Ok(())
}

fn withdraw_grants(p: &mut rtk_policy::ConsentProjection) {
    p.value = p.value.min(DerivativeValue::WithinSpace);
    p.withdraw_bridges();
}

/// The signed history must stay intact for sequencing and replication. Only
/// decisions use this view, including decisions based on a queued publication.
fn effective(
    ctx: &Ctx<'_>,
    mut held: Option<rtk_policy::ConsentProjection>,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    if let Some(p) = &mut held {
        limit(ctx, p)?;
    }
    Ok(held)
}

/// What `author` last published in `space` about derivatives of its messages, as it counts now.
pub(crate) fn projection(
    ctx: &Ctx<'_>,
    space: SpaceId,
    author: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    protected(
        ctx,
        space,
        author,
        recorded_projection(ctx.tx, space, author)?,
    )
}

fn protected(
    ctx: &Ctx<'_>,
    space: SpaceId,
    author: PrincipalId,
    current: Option<rtk_policy::ConsentProjection>,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    let Some((floor, limit)) = ctx
        .tx
        .get::<(u64, DerivativeValue)>(RETURN_FLOOR, &floor_key(space, author))?
    else {
        return effective(ctx, current);
    };
    if current.as_ref().is_some_and(|p| p.cg > floor) {
        return effective(ctx, current);
    }
    let returned = rtk_policy::ConsentProjection {
        principal: author,
        space,
        cg: floor,
        value: current.map_or(limit, |p| p.value.min(limit)),
        published_at: Timestamp::UNIX_EPOCH,
        bridge_attachments: BTreeSet::new(),
        bridge_threads: BTreeMap::new(),
    };
    effective(ctx, Some(returned))
}

pub(crate) fn recorded_projection(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    author: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    tx.get(CONSENT, &rtk_codec::to_vec(&(space, author))?)
}

/// Hold a queued copy to the burns of its source until it leaves (§8.8).
pub(crate) fn track_draft(ctx: &Ctx<'_>, id: OutboxId, source: MessageRef) -> Result<()> {
    ctx.tx.put(SOURCE, &draft_key(id, source), &id)
}

/// Hold a waiting text to the burns of a message it was made of (§8.5).
pub(crate) fn track_text(ctx: &Ctx<'_>, id: OutboxId, source: MessageRef) -> Result<()> {
    ctx.tx.put(TEXT_SOURCE, &draft_key(id, source), &id)
}

/// Whether the server announced that `message` burned, which counts for every member (§8.5).
pub(crate) fn burned_everywhere(tx: &crate::store::Tx<'_>, message: MessageRef) -> Result<bool> {
    let notice = crate::facts::burn_notice(tx, message.space, message.seq)?;
    Ok(notice.is_some_and(|notice| notice.header_digest == message.header_digest))
}

/// Transparent copies omit other spaces from their public lineage.
/// Keep the private dependencies local to the sender (§8.8).
pub(crate) fn source_spaces(ctx: &Ctx<'_>, body: &SealedBody) -> Result<BTreeSet<SpaceId>> {
    let mut spaces: BTreeSet<_> = body
        .lineage
        .derived_from
        .iter()
        .map(|source| source.space)
        .collect();
    if let Payload::External(value) = &body.payload
        && value.source.starts_with(rtk_delivery::UNNAMED_SOURCE)
    {
        let copy = DerivedContent::decode(&value.content)?;
        let event = &value.event_id;
        let full = full_statement(ctx, &copy, event)?;
        spaces.extend(
            full.statement
                .selection
                .sources
                .iter()
                .map(|source| source.space),
        );
    }
    Ok(spaces)
}

/// Whether a queued entry carries content that comes from one of `spaces`.
pub(crate) fn copied_from(
    ctx: &Ctx<'_>,
    entry: &crate::outbox::OutboxEntry,
    spaces: &BTreeSet<SpaceId>,
) -> Result<bool> {
    if spaces.is_empty() {
        return Ok(false);
    }
    let Some(bytes) = crate::outbox::body(ctx.tx, entry)? else {
        return Ok(false);
    };
    Ok(!source_spaces(ctx, &crate::store::stored_body(&bytes)?)?.is_disjoint(spaces))
}

/// Find a verified re-share supplying the current title for this exact announcement (§6.12).
/// Other derivatives of the same message do not make its thread visible.
pub(crate) fn shared_thread(
    ctx: &Ctx<'_>,
    origin: MessageRef,
) -> Result<Option<rtk_types::ThreadId>> {
    use crate::store::kind;
    let mut prefix = seq_key(origin.space, origin.seq);
    prefix.extend_from_slice(origin.space.as_bytes());
    let mut after = None;
    loop {
        let rows =
            ctx.tx
                .scan_after::<(MessageRef, MessageRef)>(COPIES, &prefix, after.as_deref(), 64)?;
        if rows.is_empty() {
            return Ok(None);
        }
        for (key, (from, copy)) in rows {
            after = Some(key);
            let Some(thread) = ctx
                .tx
                .get(kind::THREAD_TITLE_INDEX, &seq_key(copy.space, copy.seq))?
            else {
                continue;
            };
            let title = crate::space::thread_key(origin.space, thread);
            if ctx.tx.get(kind::THREAD_ORIGIN, &title)? == Some(from)
                && ctx.tx.get(kind::THREAD_TITLE_SOURCE, &title)? == Some(copy)
                && crate::receive::held(ctx.tx, copy)?.has_content()
            {
                crate::dispatch::retention_gate(ctx, copy)?.map_err(SdkError::Outcome)?;
                if from != origin {
                    return Err(Outcome::TargetMismatch.into());
                }
                return Ok(Some(thread));
            }
        }
    }
}

pub(crate) fn record_copy(ctx: &Ctx<'_>, source: MessageRef, copy: MessageRef) -> Result<()> {
    if source == copy {
        return Err(Outcome::TargetMismatch.into());
    }
    let mut key = seq_key(source.space, source.seq);
    key.extend_from_slice(&seq_key(copy.space, copy.seq));
    ctx.tx.put(COPIES, &key, &(source, copy))
}

/// Hold a queued summary to the same source-burn invalidation as an accepted managed copy (§8.8).
pub(crate) fn track_summary_draft(ctx: &Ctx<'_>, id: OutboxId, body: &SealedBody) -> Result<()> {
    if matches!(&body.payload, Payload::Control(ControlPayload::Domain { name, .. }) if name == crate::SUMMARY_CONTROL)
    {
        for source in &body.lineage.derived_from {
            track_draft(ctx, id, *source)?;
        }
    }
    Ok(())
}

/// What a queued message waits for before it can be sealed.
enum Held {
    /// Files of its own that are only on this device.
    Unsent,
    /// The copies of its sources' files.
    Copy(ExportSelection),
}

impl Endpoint {
    /// Upload what queued messages of a published space wait for (§5.1, §6.6, §7.9): files kept
    /// while the server could not be reached, and the attachments of fork drafts.
    /// The durable outbox hold prevents sending source keys or incomplete copies. A restart
    /// retries ciphertext uploads, then rechecks source consent, authority and burn before
    /// atomically replacing the draft with fresh destination keys and releasing the hold.
    pub async fn complete_held_files<B: crate::BlobTransport>(
        &self,
        destination: SpaceId,
        max_attachment_bytes: u64,
        blobs: &B,
    ) -> Result<()> {
        let ids = self
            .run(move |ctx| ctx.tx.scan::<OutboxId>(HELD_FILES, destination.as_bytes()))
            .await?;
        let mut failure = None;
        for (key, id) in ids {
            let held = self
                .run(move |ctx| {
                    let retry: Option<(u32, rtk_types::Timestamp, rtk_types::Timestamp, Outcome)> =
                        ctx.tx.get(COPY_RETRY, &id.0)?;
                    Ok(retry
                        .filter(|(_, _, due, _)| *due > ctx.now)
                        .map(|(_, _, _, reason)| reason))
                })
                .await?;
            if let Some(reason) = held {
                failure.get_or_insert(reason);
                continue;
            }
            if let Err(error) = self
                .complete_held_file(destination, id, max_attachment_bytes, blobs)
                .await
            {
                let reason = rtk_types::HasOutcome::outcome(&error);
                failure.get_or_insert(reason.clone());
                // Nothing was refused: a file kept on this device waits as long as its server
                // cannot be reached.
                if crate::attachment::unreachable(&error)
                    && self
                        .run(move |ctx| crate::attachment::has_unsent(ctx.tx, id))
                        .await?
                {
                    continue;
                }
                self.run_changed(move |ctx| {
                    let (attempts, started, _, _) = ctx
                        .tx
                        .get::<(u32, rtk_types::Timestamp, rtk_types::Timestamp, Outcome)>(
                            COPY_RETRY, &id.0,
                        )?
                        .unwrap_or((0, ctx.now, ctx.now, reason.clone()));
                    let attempts = attempts.saturating_add(1);
                    let retry =
                        ctx.retry_after(crate::handling::policy(ctx)?, attempts, started)?;
                    match retry {
                        rtk_delivery::RetryDecision::RetryAt(due) => {
                            ctx.tx
                                .put(COPY_RETRY, &id.0, &(attempts, started, due, reason))?
                        }
                        _ => {
                            if let Some(mut entry) = crate::outbox::load(ctx.tx, id)? {
                                crate::outbox::unlink_refused(ctx, &entry)?;
                                entry.state = crate::outbox::EntryState::Failed(reason.clone());
                                crate::outbox::store(ctx.tx, &entry)?;
                            }
                            ctx.tx.put(
                                "fork-copy-quarantine",
                                &id.0,
                                &(attempts, started, ctx.now, reason),
                            )?;
                            ctx.tx.delete(HELD_FILES, &key)?;
                            ctx.tx.delete(COPY_RETRY, &id.0)?;
                        }
                    }
                    Ok(())
                })
                .await?;
            }
        }
        failure.map_or(Ok(()), |outcome| Err(outcome.into()))
    }

    async fn complete_held_file<B: crate::BlobTransport>(
        &self,
        destination: SpaceId,
        id: OutboxId,
        max_attachment_bytes: u64,
        blobs: &B,
    ) -> Result<()> {
        let held = self
            .run(move |ctx| {
                let key = held_files_key(destination, id);
                let entry = crate::outbox::load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
                if matches!(entry.state, crate::outbox::EntryState::Failed(_)) {
                    ctx.tx.delete(HELD_FILES, &key)?;
                    return Ok(None);
                }
                if !matches!(entry.state, crate::outbox::EntryState::Queued) {
                    return Err(Outcome::CasConflict.into());
                }
                if crate::attachment::has_unsent(ctx.tx, id)? {
                    let record = crate::space::load(ctx.tx, destination)?;
                    if crate::native_broker::never_published(ctx, &record)? {
                        return Err(Outcome::TargetUnavailable.into());
                    }
                    return Ok(Some(Held::Unsent));
                }
                let bytes = crate::outbox::pending_body(ctx.tx, &entry)?;
                let body = crate::store::stored_body(&bytes)?;
                let Payload::External(value) = body.payload else {
                    return Err(Outcome::Malformed.into());
                };
                let content: DerivedContent = crate::store::stored("fork draft", &value.content)?;
                let plan = full_statement(ctx, &content, &value.event_id)?
                    .statement
                    .selection;
                if plan.destination != destination || entry.space != destination {
                    return Err(Outcome::TargetMismatch.into());
                }
                prepare(ctx, &plan, true, true)?;
                Ok(Some(Held::Copy(plan)))
            })
            .await?;
        let plan = match held {
            None => return Ok(()),
            Some(Held::Unsent) => return self.upload_unsent(destination, id, blobs).await,
            Some(Held::Copy(plan)) => plan,
        };
        let attachments = self
            .copy_export_attachments(&plan, max_attachment_bytes, blobs)
            .await?;
        self.run_changed(move |ctx| {
            let key = held_files_key(destination, id);
            if !ctx.tx.exists(HELD_FILES, &key)? {
                return Ok(());
            }
            let entry =
                crate::outbox::load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if let crate::outbox::EntryState::Failed(outcome) = &entry.state {
                return Err(outcome.clone().into());
            }
            if !matches!(entry.state, crate::outbox::EntryState::Queued) {
                return Err(Outcome::CasConflict.into());
            }
            let bytes = crate::outbox::pending_body(ctx.tx, &entry)?;
            let mut body = crate::store::stored_body(&bytes)?;
            send_check(ctx, id, &body.payload)?;
            let Payload::External(value) = &mut body.payload else {
                return Err(Outcome::Malformed.into());
            };
            let content: DerivedContent = crate::store::stored("fork draft", &value.content)?;
            let mut manifest = full_statement(ctx, &content, &value.event_id)?.statement;
            if manifest.selection != plan {
                return Err(Outcome::TargetMismatch.into());
            }
            manifest.attachments = attachments.iter().map(|a| a.info()).collect();
            let source = plan.sources.first().ok_or(Outcome::Malformed)?.space;
            let event = value.event_id.clone();
            if content.manifest.statement.is_without_source() {
                ctx.tx.delete(
                    PROVENANCE,
                    &unnamed_key(destination, &content.manifest.statement, &event)?,
                )?;
            }
            *value = carry(ctx, manifest, content.payloads, source, event)?;
            body.attachments = attachments.into_iter().map(|a| a.attachment).collect();
            body.file_opening = (!body.attachments.is_empty())
                .then(|| rtk_crypto::FileOpening::generate(&mut *ctx.rng));
            let (_, bytes) = body.to_plaintext(&[])?;
            crate::outbox::replace_queued_body(ctx.tx, &entry, &bytes)?;
            ctx.tx.delete(COPY_RETRY, &id.0)?;
            ctx.tx.delete(HELD_FILES, &key)
        })
        .await
    }

    async fn copy_export_attachments<B: crate::BlobTransport>(
        &self,
        selection: &ExportSelection,
        max_attachment_bytes: u64,
        blobs: &B,
    ) -> Result<Vec<crate::PreparedAttachment>> {
        let mut attachments = Vec::new();
        for source in &selection.sources {
            let infos = self.body(*source).await?.attachments;
            for (index, info) in infos.into_iter().enumerate() {
                let bytes = self
                    .read_attachment(*source, index, max_attachment_bytes, blobs)
                    .await?;
                let mut fresh = self
                    .prepare_attachment(
                        selection.destination,
                        std::io::Cursor::new(bytes),
                        info.name,
                        info.media_type,
                        max_attachment_bytes,
                        blobs,
                    )
                    .await?;
                fresh.attachment.expires_at = info.expires_at;
                attachments.push(fresh);
            }
        }
        Ok(attachments)
    }

    /// Rekey and transfer every selected attachment before assembling the disclosure adapter.
    /// Uploads are ciphertext only; disclosure starts when the journaled effect queues keys.
    pub async fn export_system_with_blobs<B: crate::BlobTransport>(
        &self,
        selection: ExportSelection,
        max_attachment_bytes: u64,
        blobs: &B,
    ) -> Result<ExportSystem> {
        let plan = selection.clone();
        let (expiry, host_operated) = self
            .run_changed(move |ctx| {
                let (_, manifest) = prepare(ctx, &plan, true, false)?;
                Ok((
                    manifest
                        .retention
                        .ceiling()
                        .map(|c| ctx.now.saturating_add(c)),
                    manifest.host_operated,
                ))
            })
            .await?;
        let attachments = self
            .copy_export_attachments(&selection, max_attachment_bytes, blobs)
            .await?;
        Ok(ExportSystem {
            endpoint: self.clone(),
            target: format!("ratatoskr:space/{}", selection.destination),
            selection,
            expiry,
            host_operated,
            attachments,
        })
    }
    /// Render managed content only after applying the destination's current burn gate.
    pub async fn derived_content(&self, reference: MessageRef) -> Result<DerivedContent> {
        self.run_changed(move |ctx| {
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, reference)? {
                return Ok(Err(outcome));
            }
            let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let body = crate::receive::held_body(ctx.tx, &held)?;
            let Payload::External(value) = body.payload else {
                return Ok(Err(Outcome::NotFound));
            };
            Ok(Ok(rtk_codec::from_slice(&value.content)?))
        })
        .await?
        .map_err(SdkError::Outcome)
    }
}

/// The source is already gone. Finish installing the carrier before applying its floor.
pub(crate) fn late_copy(ctx: &Ctx<'_>, carrier: MessageRef) -> Result<()> {
    ctx.tx
        .put(LATE, &seq_key(carrier.space, carrier.seq), &carrier)
}

/// The text, search terms, inbox entry and any provenance note are now all installed.
/// Erase them before the transaction makes any of them visible.
pub(crate) fn finish_item(ctx: &Ctx<'_>, arrival: MessageRef) -> Result<()> {
    let key = seq_key(arrival.space, arrival.seq);
    if let Some(copy) = ctx.tx.get::<MessageRef>(LATE, &key)? {
        ctx.tx.delete(LATE, &key)?;
        crate::dispatch::retire_local(ctx, copy, crate::dispatch::LocalBurn::Source)?;
    }
    Ok(())
}

fn fresh_check(tx: &crate::store::Tx<'_>, key: &[u8], now: Timestamp) -> Result<bool> {
    let bound = crate::operational::bounds(tx)?.burn_sync_max_staleness();
    Ok(tx
        .get::<Timestamp>(CHECKED, key)?
        .is_some_and(|at| at.is_fresh(now, bound))
        && !tx.exists(VERIFIED, key)?
        && !tx.exists(BURNS, key)?)
}

/// A destination feed alone cannot certify that the original still exists.
/// Ordinary local reads do not renew this disclosure window (§8.5).
pub(crate) fn source_gate(ctx: &Ctx<'_>, held: &crate::receive::MessageRecord) -> Result<()> {
    if matches!(
        held.header.statement.claimed_state_change,
        Some(rtk_proto::StateChange::FollowBurn { .. })
    ) {
        let message = held.reference();
        if !fresh_check(ctx.tx, &seq_key(message.space, message.seq), ctx.now)? {
            return Err(Outcome::PolicyInputStale.into());
        }
    }
    Ok(())
}

/// A source decision alone cannot establish deletion in the destination.
/// Report only a pending state, never the name of a private destination.
pub(crate) fn pending_deletion(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let key = seq_key(message.space, message.seq);
    if !crate::facts::proven(ctx.tx, message)? {
        return Ok(ctx.tx.exists(VERIFIED, &key)? || ctx.tx.exists(BURNS, &key)?);
    }
    let mut after = None;
    loop {
        let rows =
            ctx.tx
                .scan_after::<(MessageRef, MessageRef)>(COPIES, &key, after.as_deref(), 64)?;
        if rows.is_empty() {
            return Ok(false);
        }
        for (cursor, (source, copy)) in rows {
            if source == message
                && copy.space != source.space
                && !ctx
                    .tx
                    .exists("compact-tombstone", &seq_key(copy.space, copy.seq))?
                && !crate::facts::proven(ctx.tx, copy)?
            {
                return Ok(true);
            }
            after = Some(cursor);
        }
    }
}

// Membership of the destination authorizes the follow-up work. Losing
// access to the source alone must not prevent a destination member acting.
fn participating(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(crate::space::find(tx, space)?.is_some_and(|record| {
        !matches!(
            record.state,
            crate::SpaceState::Removed | crate::SpaceState::Leaving
        )
    }))
}

fn ask_burn(ctx: &Ctx<'_>, copy: MessageRef) -> Result<()> {
    let key = seq_key(copy.space, copy.seq);
    if !ctx.tx.exists(BURNS, &key)? {
        ctx.tx.put(BURNS, &key, &copy)?;
        ctx.tx.put(BURN_ORDER, &order_key(&key, 0), &0_u64)?;
    }
    Ok(())
}

fn retry_for(tx: &crate::store::Tx<'_>, key: &[u8]) -> BurnRetry {
    match tx.get::<BurnRetry>(BURN_RETRY, key) {
        Ok(Some(retry)) => return retry,
        Ok(None) => {}
        Err(error) => note!(
            Warn,
            Step::Storage,
            "unreadable copy retry; the copy is due at once",
            outcome = error.outcome()
        ),
    }
    (Timestamp::UNIX_EPOCH, 0, None)
}

fn set_retry(tx: &crate::store::Tx<'_>, key: &[u8], retry: BurnRetry) -> Result<()> {
    let stamp = retry.0.as_millis();
    tx.put(BURN_RETRY, key, &retry)?;
    tx.put(BURN_ORDER, &order_key(key, stamp), &stamp)
}

fn retire_burn(ctx: &Ctx<'_>, key: &[u8]) -> Result<()> {
    let due = retry_for(ctx.tx, key).0.as_millis();
    ctx.tx.delete(BURN_ORDER, &order_key(key, due))?;
    ctx.tx.delete(BURN_RETRY, key)?;
    ctx.tx.delete(BURNS, key)
}

// A lower floor can make a scheduled burn due earlier. A policy change
// never shortens the backoff from a failed submission.
pub(crate) fn reconsider_burns(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<()> {
    for key in tx.keys_after(BURN_RETRY, space.as_bytes(), &[], usize::MAX)? {
        let (due, attempts, floor) = retry_for(tx, &key);
        if floor.is_some() {
            tx.delete(BURN_ORDER, &order_key(&key, due.as_millis()))?;
            set_retry(tx, &key, (Timestamp::UNIX_EPOCH, attempts, floor))?;
        }
    }
    Ok(())
}

// A new Welcome starts after the old deliveries. Keep their routing rows
// while away and resume them only once membership is restored.
pub(crate) fn readmitted(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    for key in ctx
        .tx
        .keys_after(WATCH, space.as_bytes(), &[], usize::MAX)?
    {
        check_at(ctx.tx, &key, ctx.now)?;
    }
    for key in ctx
        .tx
        .keys_after(BURNS, space.as_bytes(), &[], usize::MAX)?
    {
        let due = retry_for(ctx.tx, &key).0.as_millis();
        ctx.tx.put(BURN_ORDER, &order_key(&key, due), &due)?;
    }
    reconsider_burns(ctx.tx, space)
}

enum CopyState {
    Gone,
    Away,
    Floor(MessageRef, Timestamp),
}

fn copy_state(ctx: &Ctx<'_>, key: &[u8]) -> Result<CopyState> {
    let Some(copy) = ctx.tx.get::<MessageRef>(BURNS, key)? else {
        return Ok(CopyState::Gone);
    };
    let Some(held) = crate::receive::message(ctx.tx, copy.space, copy.seq)? else {
        // Compaction removes the message and full tombstone before a
        // later source burn can walk the retained derivative references.
        return Ok(CopyState::Gone);
    };
    if held.reference() != copy || crate::facts::proven(ctx.tx, copy)? {
        return Ok(CopyState::Gone);
    }
    let record = crate::space::load(ctx.tx, copy.space)?;
    if matches!(
        record.state,
        crate::SpaceState::Removed | crate::SpaceState::Leaving
    ) {
        return Ok(CopyState::Away);
    }
    Ok(CopyState::Floor(
        copy,
        crate::ops::burn_floor(ctx, &record, &held)?,
    ))
}

// Reserve the retry before I/O so a timeout, restart or overlapping pass
// cannot bypass backoff. A successful submission retires both rows.
fn ready_burns(
    ctx: &mut Ctx<'_>,
    route: &crate::succession::Route,
) -> Result<Vec<(Vec<u8>, MessageRef)>> {
    let mut ready = Vec::new();
    // Index outstanding rows from before the due-time queue once.
    if !ctx.tx.exists(POLL, BURN_ORDER.as_bytes())? {
        for key in ctx.tx.keys_after(BURNS, &[], &[], usize::MAX)? {
            let due = retry_for(ctx.tx, &key).0.as_millis();
            ctx.tx.put(BURN_ORDER, &order_key(&key, due), &due)?;
        }
        ctx.tx.put(POLL, BURN_ORDER.as_bytes(), &())?;
    }
    for ordered in page_keys(ctx.tx, BURN_ORDER, route, 8, ctx.now)? {
        let Some((stamp, key)) = ordered.split_first_chunk::<8>() else {
            ctx.tx.delete(BURN_ORDER, &ordered)?;
            continue;
        };
        if u64::from_be_bytes(*stamp) > ctx.now.as_millis() {
            break;
        }
        if let Some((space, _)) = key.split_first_chunk()
            && !route.serves(SpaceId::from_bytes(*space))
        {
            continue;
        }
        ctx.tx.delete(BURN_ORDER, &ordered)?;
        let (due, attempts, waiting_for) = retry_for(ctx.tx, key);
        if due > ctx.now {
            continue;
        }
        let spread = 1 + u64::from_be_bytes(ctx.random()) % 5_000;
        match copy_state(ctx, key) {
            Ok(CopyState::Away) => continue,
            Ok(CopyState::Gone) => {
                retire_burn(ctx, key)?;
                continue;
            }
            Ok(CopyState::Floor(copy, floor)) => {
                if floor > ctx.now || waiting_for.is_some_and(|old| old > floor) {
                    let next = floor
                        .max(ctx.now)
                        .saturating_add(DurationMs::from_millis(spread));
                    set_retry(ctx.tx, key, (next, attempts, Some(floor)))?;
                    continue;
                }
                ready.push((key.to_vec(), copy));
            }
            Err(error) => note!(
                Warn,
                Step::Message,
                "burn of a copy deferred: its state is not readable",
                attempts,
                outcome = error.outcome()
            ),
        }
        let delay = (5_000_u64 << attempts.min(6)).min(295_000) + spread;
        let next = ctx.now.saturating_add(DurationMs::from_millis(delay));
        set_retry(ctx.tx, key, (next, attempts.saturating_add(1), None))?;
    }
    Ok(ready)
}

/// A member of both spaces can carry a verified global burn to the copy (§8.5).
/// The ordinary destination burn path checks authorship or the current burn right.
/// A local burn or a notice without a proof cannot authorize that request.
pub(crate) fn burn_elsewhere(ctx: &Ctx<'_>, source: MessageRef) -> Result<()> {
    if !crate::facts::proven(ctx.tx, source)? {
        return Ok(());
    }
    let prefix = seq_key(source.space, source.seq);
    ctx.tx.delete(CHECKED, &prefix)?;
    ctx.tx.delete(UNCONFIRMED, &prefix)?;
    ctx.tx.delete(VERIFIED, &prefix)?;
    retire_burn(ctx, &prefix)?;
    unwatch(ctx.tx, &prefix)?;
    let mut after = None;
    loop {
        let rows =
            ctx.tx
                .scan_after::<(MessageRef, MessageRef)>(COPIES, &prefix, after.as_deref(), 64)?;
        if rows.is_empty() {
            return Ok(());
        }
        for (key, (from, copy)) in rows {
            if from == source && copy.space != source.space {
                ask_burn(ctx, copy)?;
            }
            after = Some(key);
        }
    }
}

pub(crate) fn check_failed(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    ctx.tx
        .exists(UNCONFIRMED, &seq_key(message.space, message.seq))
}

// Zero sorts never-checked copies first. The reverse index lets a burn
// remove its one scheduled visit without scanning the destination history.
fn order_key(key: &[u8], stamp: u64) -> Vec<u8> {
    [stamp.to_be_bytes().as_slice(), key].concat()
}

fn unschedule(tx: &crate::store::Tx<'_>, key: &[u8]) -> Result<()> {
    match tx.get::<u64>(LAST, key) {
        Ok(None) => return Ok(()),
        Ok(Some(old)) => tx.delete(ORDER, &order_key(key, old))?,
        Err(error) if crate::receive::permanent_fault(&error) => {
            // The reverse index is disposable. Recover this copy's visits from the
            // timestamp-prefixed keys before check_at installs its new visit.
            for ordered in tx.keys_after(ORDER, &[], &[], usize::MAX)? {
                if ordered.get(8..) == Some(key) {
                    tx.delete(ORDER, &ordered)?;
                }
            }
        }
        Err(error) => return Err(error),
    }
    tx.delete(LAST, key)
}

fn unwatch(tx: &crate::store::Tx<'_>, key: &[u8]) -> Result<()> {
    unschedule(tx, key)?;
    tx.delete(WATCH, key)
}

fn next_check(tx: &crate::store::Tx<'_>, at: Timestamp) -> Result<Timestamp> {
    let third = crate::operational::bounds(tx)?
        .burn_sync_max_staleness()
        .as_millis()
        / 3;
    Ok(at.saturating_add(DurationMs::from_millis(third + 1)))
}

fn check_at(tx: &crate::store::Tx<'_>, key: &[u8], due: Timestamp) -> Result<()> {
    unschedule(tx, key)?;
    let stamp = due.as_millis();
    tx.put(LAST, key, &stamp)?;
    tx.put(ORDER, &order_key(key, stamp), &stamp)
}

fn due_copies<T: Serialize + serde::de::DeserializeOwned>(
    tx: &crate::store::Tx<'_>,
    now: Timestamp,
    route: &crate::succession::Route,
) -> Result<Vec<T>> {
    let mut copies = Vec::new();
    for ordered in page_keys(tx, ORDER, route, 32, now)? {
        let Some((stamp, key)) = ordered.split_first_chunk::<8>() else {
            tx.delete(ORDER, &ordered)?;
            continue;
        };
        if u64::from_be_bytes(*stamp) > now.as_millis() {
            break;
        }
        match tx.require(WATCH, key, "scheduled projection") {
            Ok(copy) => copies.push(copy),
            Err(error) => {
                note!(
                    Warn,
                    Step::Message,
                    "watch over a copy's source deferred to the next check",
                    outcome = error.outcome()
                );
                check_at(tx, key, next_check(tx, now)?)?;
            }
        }
    }
    Ok(copies)
}

// A disconnected route can leave a full page due. Each connection walks
// past those rows without claiming or rescheduling another route's work.
fn page_keys(
    tx: &crate::store::Tx<'_>,
    queue: &str,
    route: &crate::succession::Route,
    limit: usize,
    now: Timestamp,
) -> Result<Vec<Vec<u8>>> {
    if !route.scoped() {
        return tx.keys_after(queue, &[], &[], limit);
    }
    let mut cursor = queue.as_bytes().to_vec();
    cursor.push(0);
    if let Some(space) = route.space {
        cursor.extend_from_slice(space.as_bytes());
    }
    let after = tx.get::<Vec<u8>>(POLL, &cursor)?;
    let mut keys = tx.keys_after(queue, &[], after.as_deref().unwrap_or_default(), limit)?;
    keys.retain(|key| {
        key.first_chunk::<8>()
            .is_none_or(|stamp| u64::from_be_bytes(*stamp) <= now.as_millis())
    });
    if keys.is_empty() && after.is_some() {
        keys = tx.keys_after(queue, &[], &[], limit)?;
    }
    if let Some(key) = keys.last() {
        tx.put(POLL, &cursor, key)?;
    }
    Ok(keys)
}

const ROUND: std::time::Duration = std::time::Duration::from_secs(1);

impl BrokerClient {
    /// The schedule advances only for checks actually started. A failed check
    /// cannot invalidate or extend the last signed negative answer.
    async fn check_copy(
        &self,
        (copy, binding): Watch,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        use rtk_broker::wire::{CheckProjection, ProjectionStatus};
        if tokio::time::Instant::now() >= deadline {
            return Ok(());
        }
        let target = copy.message;
        let source = copy.sources.first().ok_or(Outcome::Malformed)?.space;
        let Some(header) = self
            .endpoint
            .run(move |ctx| {
                let key = seq_key(target.space, target.seq);
                if !ctx.tx.exists(WATCH, &key)? {
                    return Ok(None);
                }
                if !participating(ctx.tx, target.space)? {
                    unschedule(ctx.tx, &key)?;
                    return Ok(None);
                }
                if crate::facts::proven(ctx.tx, target)? {
                    unwatch(ctx.tx, &key)?;
                    return Ok(None);
                }
                let Some(held) = crate::receive::message(ctx.tx, target.space, target.seq)? else {
                    unwatch(ctx.tx, &key)?;
                    return Ok(None);
                };
                check_at(ctx.tx, &key, next_check(ctx.tx, ctx.now)?)?;
                Ok(Some(held.header))
            })
            .await?
        else {
            return Ok(());
        };
        let query = CheckProjection {
            sources: copy.sources,
            salt: binding.salt,
        };
        let answer: Result<ProjectionStatus> =
            tokio::time::timeout_at(deadline, self.request(&query, ROUND))
                .await
                .unwrap_or_else(|_| Err(Outcome::TimedOut.into()));
        let answer = answer.and_then(|reply| {
            let proof = rtk_proto::ProjectionProof::following(
                reply.end,
                reply.handovers,
                binding.opening,
                &binding.sequencer,
                source,
            )?;
            proof.check_binding(&header)?;
            Ok(proof)
        });
        let failure = self
            .endpoint
            .run(move |ctx| {
                let key = seq_key(target.space, target.seq);
                if !ctx.tx.exists(WATCH, &key)? {
                    return Ok(None);
                }
                if !participating(ctx.tx, target.space)? {
                    return unschedule(ctx.tx, &key).map(|()| None);
                }
                match answer {
                    Ok(proof) if proof.answer.statement.burned => {
                        // Never ask again or reopen disclosure while delivery is
                        // deferred. Persist the proof before trying the destination.
                        ctx.tx.put(VERIFIED, &key, &proof)?;
                        ask_burn(ctx, target)?;
                        unwatch(ctx.tx, &key)?;
                    }
                    Ok(proof) => {
                        let at = proof.answer.statement.checked_at;
                        if !at.is_fresh(ctx.now, ctx.bounds()?.burn_sync_max_staleness())
                            || ctx
                                .tx
                                .get::<Timestamp>(CHECKED, &key)?
                                .is_some_and(|old| old > at)
                        {
                            ctx.tx.put(UNCONFIRMED, &key, &())?;
                            return Ok(None);
                        }
                        ctx.tx.put(CHECKED, &key, &at)?;
                        check_at(ctx.tx, &key, next_check(ctx.tx, at)?)?;
                    }
                    Err(error) => {
                        ctx.tx.put(UNCONFIRMED, &key, &())?;
                        return Ok(Some(error));
                    }
                }
                ctx.tx.delete(UNCONFIRMED, &key)?;
                Ok(None)
            })
            .await?;
        failure.map_or(Ok(()), Err)
    }

    async fn poll_copies(&self) -> Result<()> {
        use futures::StreamExt;
        let scope = self.successor_space;
        let copies = self
            .endpoint
            .run(move |ctx| {
                let poll = scope
                    .as_ref()
                    .map_or(&[][..], |space| space.as_bytes().as_slice());
                if let Some(at) = ctx.tx.get::<Timestamp>(POLL, poll)?
                    && at <= ctx.now
                    && at.saturating_add(DurationMs::from_secs(2)) > ctx.now
                {
                    return Ok(Vec::new());
                }
                let route = crate::succession::Route::load(ctx, scope)?.0;
                let mut batch = due_copies::<Watch>(ctx.tx, ctx.now, &route)?;
                if !batch.is_empty() {
                    ctx.tx.put(POLL, poll, &ctx.now)?;
                }
                let mut asked = Vec::with_capacity(batch.len());
                for (copy, binding) in batch.drain(..) {
                    // Whoever holds only the copy has no route to the original's server. The one
                    // that serves the copy asks for them.
                    let here = copy.sources.iter().all(|source| route.serves(source.space))
                        || (route.serves(copy.message.space)
                            && copy.sources.first().map_or(Ok(false), |source| {
                                crate::space::find(ctx.tx, source.space).map(|held| held.is_none())
                            })?);
                    if here {
                        asked.push((copy, binding));
                    }
                }
                Ok(asked)
            })
            .await?;
        let deadline = tokio::time::Instant::now() + ROUND;
        let mut checks = futures::stream::iter(copies)
            .map(|copy| self.check_copy(copy, deadline))
            .buffer_unordered(8);
        while let Some(result) = checks.next().await {
            if let Err(error) = result {
                note!(
                    Warn,
                    Step::Message,
                    "whether a copy's source still stands was not checked; asked again when due",
                    limit = ROUND,
                    outcome = error.outcome()
                );
            }
        }
        Ok(())
    }

    async fn submit_copy_burn(&self, copy: MessageRef) -> Result<bool> {
        use rtk_broker::wire::{AuthorityAck, ProjectionBurn};
        let (done, proof) = self
            .endpoint
            .run(move |ctx| {
                let key = seq_key(copy.space, copy.seq);
                if !participating(ctx.tx, copy.space)? {
                    return Err(Outcome::PolicyDenied.into());
                }
                Ok((
                    crate::facts::proven(ctx.tx, copy)?,
                    ctx.tx.get::<rtk_proto::ProjectionProof>(VERIFIED, &key)?,
                ))
            })
            .await?;
        if done {
            return Ok(false);
        }
        if let Some(end) = proof {
            let ack: AuthorityAck = self
                .request(&ProjectionBurn { target: copy, end }, ROUND)
                .await?;
            return Ok(!ack.deduplicated);
        }
        let request = self.endpoint.request_burn(copy).await?;
        self.burn(request).await?;
        Ok(true)
    }

    /// Bound source checks and retries independently (§8.5, §8.8). The burn of a copy ends its
    /// own uses of its files at the destination, so no request names them.
    /// A timeout may lose an acknowledgment. The durable target remains for
    /// the next pass and a confirmed burn removes it in the feed transaction.
    pub async fn burn_copies(&self) -> Result<usize> {
        self.poll_copies().await?;
        let scope = self.successor_space;
        let waiting = self
            .endpoint
            .run(move |ctx| {
                let route = crate::succession::Route::load(ctx, scope)?.0;
                ready_burns(ctx, &route)
            })
            .await?;
        let mut burned = 0;
        let deadline = tokio::time::Instant::now() + ROUND;
        let attempts = waiting.into_iter().map(|(key, copy)| async move {
            (
                key,
                tokio::time::timeout_at(deadline, self.submit_copy_burn(copy)).await,
            )
        });
        for (key, result) in futures::future::join_all(attempts).await {
            match result {
                Err(_) => {
                    note!(
                        Warn,
                        Step::Message,
                        "burn of a copy got no answer in time; tried again when due",
                        limit = ROUND
                    );
                    continue;
                }
                Ok(Ok(new)) => {
                    burned += usize::from(new);
                    self.endpoint.run(move |ctx| retire_burn(ctx, &key)).await?;
                }
                Ok(Err(error)) => {
                    note!(
                        Warn,
                        Step::Message,
                        "burn of a copy failed; tried again when due",
                        outcome = error.outcome()
                    );
                }
            }
        }
        Ok(burned)
    }
}

/// Traverse on disk so an adversarial derivative graph cannot exhaust the stack or memory.
pub(crate) fn burn_sources(ctx: &Ctx<'_>, source: MessageRef) -> Result<()> {
    const WORK: &str = "derivative-burn-work";
    // Whoever only reads its own copy up, or burns it, may still send what it wrote of it (§8.5).
    let everywhere = burned_everywhere(ctx.tx, source)?;
    ctx.tx
        .put(WORK, &seq_key(source.space, source.seq), &source)?;
    while let Some((work_key, original)) =
        ctx.tx.scan_after::<MessageRef>(WORK, &[], None, 1)?.pop()
    {
        ctx.tx.delete(WORK, &work_key)?;
        let prefix = seq_key(original.space, original.seq);
        let mut after = None;
        loop {
            let rows = ctx.tx.scan_after::<(MessageRef, MessageRef)>(
                COPIES,
                &prefix,
                after.as_deref(),
                64,
            )?;
            if rows.is_empty() {
                break;
            }
            for (key, (from, copy)) in rows {
                if from == original
                    && crate::receive::message(ctx.tx, copy.space, copy.seq)?
                        .is_some_and(|m| m.has_content() && m.reference() == copy)
                    && crate::dispatch::retire_one(ctx, copy, crate::dispatch::LocalBurn::Source)?
                {
                    ctx.tx.put(WORK, &seq_key(copy.space, copy.seq), &copy)?;
                }
                after = Some(key);
            }
        }
        crate::lineage::end_with(ctx, original, |made| {
            ctx.tx.put(WORK, &seq_key(made.space, made.seq), &made)
        })?;
        for kind in [SOURCE, TEXT_SOURCE] {
            if kind == TEXT_SOURCE && !everywhere {
                continue;
            }
            let mut after = None;
            loop {
                let rows = ctx
                    .tx
                    .scan_after::<OutboxId>(kind, &prefix, after.as_deref(), 64)?;
                if rows.is_empty() {
                    break;
                }
                for (key, id) in rows {
                    crate::outbox::burn_draft(ctx, id)?;
                    after = Some(key);
                }
            }
        }
    }
    Ok(())
}

/// Whether `payload` widens a decision in whose place another was sequenced already. Everybody read that
/// one, so it counts for nobody any more, whenever it is sequenced.
pub(crate) fn lost_publication(ctx: &Ctx<'_>, payload: &Payload) -> Result<bool> {
    let Payload::Control(ControlPayload::Domain { name, body }) = payload else {
        return Ok(false);
    };
    if !matches!(name.as_str(), CONSENT_CONTROL | WIDENING_CONTROL) {
        return Ok(false);
    }
    let next = publication(name, body)?.0;
    if name == CONSENT_CONTROL {
        let held = last_published(ctx, next.space, next.principal)?;
        return Ok(held
            .as_ref()
            .is_some_and(|held| held.cg >= next.cg || widens(&next, held))
            || lost_base(body, &next, held.as_ref())?);
    }
    let key = rtk_codec::to_vec(&(next.space, next.principal))?;
    let held: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
    Ok(held.is_some_and(|held| held.cg >= next.cg))
}

/// A queued export is checked again immediately before it is encrypted or transmitted.
pub(crate) fn send_check(ctx: &mut Ctx<'_>, id: OutboxId, payload: &Payload) -> Result<()> {
    if let Payload::Control(ControlPayload::Domain { name, body }) = payload
        && name == CONSENT_CONTROL
    {
        // Written while this device was away, and withdrawn from another meanwhile. With the same
        // generation it goes out and loses the race for it, which its author is told.
        let next = publication(name, body)?.0;
        if needless(ctx, next.space, id)? {
            forget_queued(ctx, next.space, next.principal, next.cg)?;
            return Err(Outcome::PolicyDenied.into());
        }
        let held = last_published(ctx, next.space, next.principal)?;
        let Some(held) = held.filter(|held| next.cg > held.cg) else {
            return Ok(());
        };
        if (widens(&next, &held) && !default_only(ctx, &held)?) || restores(ctx, &next, &held)? {
            // Carry any withdrawal without restoring the value or a bridge.
            let thread = crate::space::load(ctx.tx, next.space)?.main_thread;
            carry_lost_tightening(ctx, thread, name, body)?;
            return Err(Outcome::PolicyDenied.into());
        }
        return Ok(());
    }
    if let Payload::Control(ControlPayload::Domain { name, body }) = payload
        && name == WIDENING_CONTROL
    {
        // Do not send a decision whose base another device already replaced, only what it takes back.
        let Widening {
            projection,
            decision,
            ..
        } = rtk_codec::from_slice(body)?;
        let key = rtk_codec::to_vec(&(projection.space, projection.principal))?;
        let held: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
        return match *decision.statement.body.opened() {
            ControllerStatementBody::DerivativeLoosen { base, .. }
                if held.as_ref().is_some_and(|held| held.cg == base) =>
            {
                Ok(())
            }
            _ => {
                let thread = crate::space::load(ctx.tx, projection.space)?.main_thread;
                carry_lost_tightening(ctx, thread, name, body)?;
                Err(Outcome::PolicyDenied.into())
            }
        };
    }
    if let Payload::External(value) = payload
        && value.source.starts_with(rtk_delivery::UNNAMED_SOURCE)
        && DerivedContent::decode(&value.content)?
            .manifest
            .statement
            .selection
            .separate_export
        && ctx
            .tx
            .get::<rtk_types::EffectId>(SEPARATE_EXPORT, &id.0)?
            .is_none_or(|effect| effect.to_string() != value.event_id)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    check_export(ctx, payload)
}

pub(crate) fn check_export(ctx: &mut Ctx<'_>, payload: &Payload) -> Result<()> {
    let Payload::External(value) = payload else {
        return Ok(());
    };
    if !value.source.starts_with("ratatoskr:space/") {
        return Ok(());
    }
    let content: DerivedContent = rtk_codec::from_slice(&value.content)?;
    let full = full_statement(ctx, &content, &value.event_id)?.statement;
    let plan = &full.selection;
    let source = plan.sources.first().ok_or(Outcome::Malformed)?.space;
    let new_fork = ctx
        .tx
        .get::<ExportSelection>(
            "fork-source-selection",
            &rtk_codec::to_vec(&(plan.destination, source))?,
        )?
        .as_ref()
        == Some(plan);
    let (payloads, current) = prepare(ctx, plan, true, new_fork)?;
    let old = &full;
    if current.source_policy != old.source_policy
        || current.destination_policy != old.destination_policy
        || current.host_operated != old.host_operated
        || (plan.separate_export && (current.retention != old.retention || !old.declassified))
        || rtk_proto::tagged_digest("ratatoskr.sdk.derivative-content", &payloads)?
            != old.content_digest
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}
impl Endpoint {
    /// Source-space inventory: each recipient group is declared as “projection to <space>”.
    /// Only routing references survive a destination burn; no content digest or prose does.
    pub async fn projection_inventory(
        &self,
        source: SpaceId,
        after: Option<MessageRef>,
        limit: usize,
    ) -> Result<Vec<ProjectionCopy>> {
        if limit == 0 || limit > 128 {
            return Err(Outcome::Overloaded.into());
        }
        self.run(move |ctx| {
            crate::space::load(ctx.tx, source)?;
            let from =
                after.map(|m| [source.as_bytes().to_vec(), seq_key(m.space, m.seq)].concat());
            let mut output = Vec::new();
            for (_, copy) in ctx.tx.scan_after::<ProjectionCopy>(
                "projection-inventory",
                source.as_bytes(),
                from.as_deref(),
                limit,
            )? {
                if copy.sources.iter().any(|s| s.space == source) {
                    output.push(copy);
                }
            }
            Ok(output)
        })
        .await
    }
}

pub(crate) fn burn_manifest(tx: &crate::store::Tx<'_>, message: MessageRef) -> Result<()> {
    tx.delete(MANIFEST, &seq_key(message.space, message.seq))
}

pub(crate) fn author_consent(
    ctx: &Ctx<'_>,
    reference: MessageRef,
    author: PrincipalId,
    body: &SealedBody,
    kind: rtk_policy::DerivativeKind,
) -> Result<()> {
    author_consent_at(ctx, reference, author, body, kind, false)
}
pub(crate) fn author_summary_consent(
    ctx: &Ctx<'_>,
    reference: MessageRef,
    author: PrincipalId,
    body: &SealedBody,
) -> Result<()> {
    author_consent_at(
        ctx,
        reference,
        author,
        body,
        rtk_policy::DerivativeKind::Project,
        true,
    )
}
fn author_consent_at(
    ctx: &Ctx<'_>,
    reference: MessageRef,
    author: PrincipalId,
    body: &SealedBody,
    kind: rtk_policy::DerivativeKind,
    within_space: bool,
) -> Result<()> {
    let author = crate::reshare::decides(body, author)?;
    let record = crate::space::load(ctx.tx, reference.space)?;
    let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if !within_space {
        source_gate(ctx, &held)?;
    }
    crate::governance::derivative_narrowing_gate(
        ctx,
        &record,
        author,
        held.header.statement.thread,
        !within_space,
    )?;
    let published = projection(ctx, reference.space, author)?;
    let exception = relaxed(ctx, reference, author, None)?;
    let policy = exception.as_ref().unwrap_or(&body.derivative_policy);
    let decision = if within_space {
        let value = published.map_or(DerivativeValue::WithinSpace, |p| p.value);
        rtk_policy::evaluate_within_space_derivative(policy.project, value)
    } else {
        let mut projections = rtk_policy::ProjectionStore::default();
        if let Some(projection) = published {
            projections.accept(projection)?;
        }
        rtk_policy::evaluate_derivative_export_kind(
            ctx.now,
            author,
            reference.space,
            policy,
            &projections,
            kind,
            None,
            ctx.bounds()?.consent_freshness(),
        )?
    };
    if decision != rtk_policy::DerivativeExportDecision::Allowed {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    Ok(())
}

/// Check ordinary in-space quote consent without requiring permission to export outside
/// the space (PRD §6.7, §8.8, §12.9). A published narrowing remains effective at creation.
pub(crate) fn quote_consent(
    ctx: &Ctx<'_>,
    reference: MessageRef,
    author: PrincipalId,
    body: &SealedBody,
) -> Result<()> {
    let author = crate::reshare::decides(body, author)?;
    if relaxed(ctx, reference, author, None)?
        .as_ref()
        .unwrap_or(&body.derivative_policy)
        .quote
        == DerivativeValue::Deny
    {
        return Err(Outcome::QuoteDeniedByAuthor.into());
    }
    let record = crate::space::load(ctx.tx, reference.space)?;
    let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
        .ok_or(Outcome::NotFound)?;
    source_gate(ctx, &held)?;
    crate::governance::derivative_narrowing_gate(
        ctx,
        &record,
        author,
        held.header.statement.thread,
        false,
    )?;
    // Freshness gates export. A known refusal still holds within the space.
    if projection(ctx, reference.space, author)?.is_some_and(|p| p.value == DerivativeValue::Deny) {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Consent,
            "author denied quotations in the source space",
            space = reference.space
        );
        return Err(Outcome::QuoteDeniedByAuthor.into());
    }
    Ok(())
}

#[test]
fn a_stopped_route_cannot_hold_the_next_page_of_burns() {
    let db =
        crate::store::Db::new(rtk_store::EndpointStore::in_memory().unwrap(), [28; 32]).unwrap();
    db.txn(|tx| {
        let now = Timestamp::from_millis(1_000);
        for position in 1_u64..=9 {
            tx.put(BURN_ORDER, &order_key(&position.to_be_bytes(), 0), &0_u64)?;
        }
        let mut route = crate::succession::Route::default();
        route.space = Some(SpaceId::from_bytes([1; 16]));
        assert_eq!(page_keys(tx, BURN_ORDER, &route, 8, now)?.len(), 8);
        let first = route.clone();
        route.space = Some(SpaceId::from_bytes([2; 16]));
        assert_eq!(page_keys(tx, BURN_ORDER, &route, 8, now)?.len(), 8);
        assert_eq!(
            page_keys(tx, BURN_ORDER, &first, 8, now)?,
            [order_key(&9_u64.to_be_bytes(), 0)]
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_backlog_cannot_extend_a_source_check() {
    let db =
        crate::store::Db::new(rtk_store::EndpointStore::in_memory().unwrap(), [29; 32]).unwrap();
    db.txn(|tx| {
        let now = Timestamp::from_millis(1_000_000);
        for index in 1_u64..=3608 {
            tx.put(WATCH, &index.to_be_bytes(), &index)?;
            check_at(tx, &index.to_be_bytes(), Timestamp::UNIX_EPOCH)?;
        }
        let last = 3608_u64.to_be_bytes();
        tx.put(CHECKED, &last, &Timestamp::from_millis(99_999))?;
        assert!(!fresh_check(tx, &last, now)?);
        for _ in 0..112 {
            let batch = due_copies::<u64>(tx, now, &Default::default())?;
            assert_eq!(batch.len(), 32);
            for id in batch {
                check_at(tx, &id.to_be_bytes(), next_check(tx, now)?)?;
            }
        }
        assert!(!fresh_check(tx, &last, now)?);
        assert_eq!(
            *due_copies::<u64>(tx, now, &Default::default())?
                .last()
                .unwrap(),
            3608
        );
        tx.put(CHECKED, &last, &now)?;
        assert!(fresh_check(tx, &last, now)?);
        Ok(())
    })
    .unwrap();
}

#[test]
fn only_overdue_copies_are_polled_oldest_first() {
    let db =
        crate::store::Db::new(rtk_store::EndpointStore::in_memory().unwrap(), [32; 32]).unwrap();
    db.txn(|tx| {
        let now = Timestamp::from_millis(1_000_000);
        for (copy, age) in [(1_u64, 300_000), (2, 300_001), (3, 600_000)] {
            let key = copy.to_be_bytes();
            tx.put(WATCH, &key, &copy)?;
            let checked = Timestamp::from_millis(1_000_000 - age);
            tx.put(CHECKED, &key, &checked)?;
            check_at(tx, &key, next_check(tx, checked)?)?;
        }
        assert_eq!(due_copies::<u64>(tx, now, &Default::default())?, [3, 2]);
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_failed_question_does_not_revoke_a_fresh_answer() {
    let db =
        crate::store::Db::new(rtk_store::EndpointStore::in_memory().unwrap(), [33; 32]).unwrap();
    db.txn(|tx| {
        let key = b"copy";
        tx.put(CHECKED, key, &Timestamp::from_millis(600_000))?;
        tx.put(UNCONFIRMED, key, &())?;
        assert!(fresh_check(tx, key, Timestamp::from_millis(1_000_000))?);
        Ok(())
    })
    .unwrap();
}
