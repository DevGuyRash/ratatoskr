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
use rtk_proto::{
    ControlPayload, ControllerStatementBody, DerivativePolicy, DerivativeValue, DisclosedObject,
    DisclosurePath, ExternalPayload, HeaderBurnClass, Payload, RecipientClass, SealedBody, Signed,
    SignedControllerStatement,
};
use rtk_types::{
    DurationMs, HasOutcome, MessageRef, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONSENT_CONTROL: &str = "rtk-sdk.derivative-consent";
/// A projection that is wider than the one before it, with its author's signed decision.
pub(crate) const WIDENING_CONTROL: &str = "rtk-sdk.derivative-widening";
pub(crate) const CONSENT: &str = "derivative-consent";
/// The generation of the widening this endpoint last queued for its own principal in a space.
const WIDENING_QUEUED: &str = "derivative-widening-queued";
/// The bridge attachments this endpoint last added to its own principal's projection in a space.
const OPT_INS_QUEUED: &str = "derivative-opt-ins-queued";
/// The projection this endpoint last queued for its own principal in a space, before it is
/// sequenced and applied as `CONSENT`.
const CONSENT_QUEUED: &str = "derivative-consent-queued";
const EXPORTED: &str = "derived-effect";
const SOURCE: &str = "derived-source";
const COPIES: &str = "derived-copies";
/// Ciphertext references awaiting a global burn and their removal requests afterwards.
const FILES: &str = "projection-files";
const REMOVE: &str = "projection-files-remove";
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
/// The control that tells the members of a transparent space where a copy in it came from: the
/// signed statement the copy itself only gives without its source. Controls stay sealed there.
pub(crate) const PROVENANCE_CONTROL: &str = "rtk-sdk.copy-provenance";
/// The full statement of a copy this device is about to send without its source, by the digest of
/// what it sends. It ends with the draft.
const PROVENANCE: &str = "copy-provenance";
pub(crate) const FORK_ATTACHMENTS: &str = "fork-attachments-pending";

pub(crate) fn fork_attachment_key(space: SpaceId, id: OutboxId) -> Vec<u8> {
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
    let key = rtk_codec::to_vec(&(space, me))?;
    let applied: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
    let queued: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT_QUEUED, &key)?;
    let widening: Option<u64> = ctx.tx.get(WIDENING_QUEUED, &key)?;
    Ok(match (applied, queued) {
        (Some(applied), Some(queued))
            if queued.cg > applied.cg
                && (!widens(&queued, &applied) || widening == Some(queued.cg))
                && !restores(ctx, &queued, &applied)? =>
        {
            Some(queued)
        }
        (applied, queued) => applied.or(queued),
    })
}

/// The projection of `me` that may be published again because it grows old: the applied one, and
/// only while no other of this device waits. The renewal then has the generation right after what
/// it renews, so it is refused wherever another device's decision was sequenced in between. A
/// renewal of one that waits would skip that generation and undo the other's withdrawal.
pub(crate) fn renewable_projection(
    ctx: &Ctx<'_>,
    space: SpaceId,
    me: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    let applied: Option<rtk_policy::ConsentProjection> =
        ctx.tx.get(CONSENT, &rtk_codec::to_vec(&(space, me))?)?;
    let latest = latest_own_projection(ctx, space, me)?;
    Ok(applied.filter(|applied| latest.as_ref() == Some(applied)))
}

/// Whether `next` is wider than the decision `held` of the same author. No device can publish that
/// by itself (§12.9): either their controllers signed it, or its device had not read `held`.
fn widens(next: &rtk_policy::ConsentProjection, held: &rtk_policy::ConsentProjection) -> bool {
    breadth(next.value) > breadth(held.value) && !undecided(held)
}

/// The bridge attachments added to a projection, and what it can follow: the projection applied then,
/// and those of this device that waited before it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OptIns {
    attachments: BTreeSet<rtk_types::RegistrationId>,
    after: Vec<rtk_policy::ConsentProjection>,
}

/// Whether `next`, a projection of this endpoint's principal, names a bridge attachment that `held`
/// does not, without having been added to it. It was copied from a decision that another device
/// withdrew, and only the author's manifest opts in again ([`Endpoint::sync_bridge_consent`]).
fn restores(
    ctx: &Ctx<'_>,
    next: &rtk_policy::ConsentProjection,
    held: &rtk_policy::ConsentProjection,
) -> Result<bool> {
    if next.bridge_attachments.is_subset(&held.bridge_attachments) {
        return Ok(false);
    }
    let key = rtk_codec::to_vec(&(next.space, next.principal))?;
    let added: Option<OptIns> = ctx.tx.get(OPT_INS_QUEUED, &key)?;
    Ok(!added.is_some_and(|added| {
        added.after.contains(held) && next.bridge_attachments.is_subset(&added.attachments)
    }))
}

/// Remember which attachments `next`, about to be queued, adds, and to what.
fn remember_opt_ins(ctx: &Ctx<'_>, next: &rtk_policy::ConsentProjection) -> Result<()> {
    let key = rtk_codec::to_vec(&(next.space, next.principal))?;
    let applied: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
    let named = applied.as_ref().map(|applied| &applied.bridge_attachments);
    if named.is_some_and(|named| next.bridge_attachments.is_subset(named)) {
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
    for follows in [
        applied,
        latest_own_projection(ctx, next.space, next.principal)?,
    ] {
        after.extend(follows.filter(|follows| !after.contains(follows)));
    }
    let attachments = next.bridge_attachments.clone();
    ctx.tx
        .put(OPT_INS_QUEUED, &key, &OptIns { attachments, after })
}

/// Whether the value of `projection` is nobody's decision: a device that held none of its author's
/// published it for a bridge they opted in to ([`Endpoint::sync_bridge_consent`]). An author who
/// decides first names no bridge in it.
fn undecided(projection: &rtk_policy::ConsentProjection) -> bool {
    projection.cg == 1 && !projection.bridge_attachments.is_empty()
}

/// What a message of this endpoint's principal to `space` says about derivatives where its author
/// says nothing about that one message (§8.8): what they decided for the space. An author who
/// published `allow` allows every kind but bridges, which each need an opt-in of their own
/// (§12.9). Who published `deny` says so in each message, because the message keeps it when they
/// widen their decision later. For everybody else it is the default, within the space.
pub(crate) fn standing_policy(ctx: &Ctx<'_>, space: SpaceId) -> Result<DerivativePolicy> {
    let decided = latest_own_projection(ctx, space, ctx.principal()?)?;
    let value = decided.map_or_else(DerivativeValue::default, |decided| decided.value);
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
    let Some(decided) = latest_own_projection(ctx, space, ctx.principal()?)? else {
        return Ok(false);
    };
    let bridged = !policy.bridge_platforms.is_empty() && policy.cross_post != DerivativeValue::Deny;
    for value in [
        &mut policy.quote,
        &mut policy.cross_post,
        &mut policy.snapshot,
        &mut policy.webhook,
        &mut policy.project,
    ] {
        *value = (*value).min(decided.value);
    }
    if bridged {
        // One that forbids cross-posts outright crosses no bridge.
        policy.cross_post = policy.cross_post.max(DerivativeValue::WithinSpace);
    }
    Ok(bridged && decided.value == DerivativeValue::Deny)
}

/// How much a derivative decision allows: a lower value is narrower (§12.9).
fn breadth(value: DerivativeValue) -> u8 {
    match value {
        DerivativeValue::Deny => 0,
        DerivativeValue::WithinSpace => 1,
        DerivativeValue::Allow => 2,
    }
}

/// Whether the projection in `bytes` only takes back something of what this principal has published in
/// `space`: somebody who says no is heard at once, whoever joined meanwhile.
pub(crate) fn withdraws(ctx: &Ctx<'_>, space: SpaceId, bytes: &[u8]) -> Result<bool> {
    let next: rtk_policy::ConsentProjection = rtk_codec::from_slice(bytes)?;
    let key = rtk_codec::to_vec(&(space, ctx.principal()?))?;
    let Some(held) = ctx.tx.get::<rtk_policy::ConsentProjection>(CONSENT, &key)? else {
        return Ok(false);
    };
    let attached = next.bridge_attachments.is_subset(&held.bridge_attachments);
    Ok(attached
        && breadth(next.value) <= breadth(held.value)
        && (next.bridge_attachments != held.bridge_attachments || next.value != held.value))
}

/// The projection `lost` of this principal, from this device or another of theirs, was sequenced
/// after another took its generation, and was refused at every member that held that one (§12.9).
/// A tightening must reach the export boundary within `consent-freshness` plus synchronization time,
/// so what `lost` narrows is published again at the next generation: the narrower value of the two,
/// and only the bridge attachments both name. A loosening is not carried forward; its author learns
/// it lost (`cas-conflict`). Where several devices carry the same one, the first to be sequenced
/// counts. Returns whether the tightening was published again.
pub(crate) fn carry_lost_tightening(
    ctx: &mut Ctx<'_>,
    thread: ThreadId,
    lost: &[u8],
) -> Result<bool> {
    let lost: rtk_policy::ConsentProjection = rtk_codec::from_slice(lost)?;
    if undecided(&lost) {
        return Ok(false);
    }
    let key = rtk_codec::to_vec(&(lost.space, lost.principal))?;
    let Some(held) = ctx.tx.get::<rtk_policy::ConsentProjection>(CONSENT, &key)? else {
        return Ok(false);
    };
    let value = if breadth(lost.value) < breadth(held.value) {
        lost.value
    } else {
        held.value
    };
    let bridge_attachments: BTreeSet<_> = held
        .bridge_attachments
        .intersection(&lost.bridge_attachments)
        .copied()
        .collect();
    if value == held.value && bridge_attachments == held.bridge_attachments {
        return Ok(false);
    }
    let next = latest_own_projection(ctx, lost.space, lost.principal)?
        .map_or(held.cg, |latest| latest.cg.max(held.cg))
        .max(lost.cg)
        .checked_add(1)
        .ok_or(SdkError::Outcome(Outcome::Malformed))?;
    queue_projection(
        ctx,
        thread,
        &rtk_policy::ConsentProjection {
            principal: lost.principal,
            space: lost.space,
            cg: next,
            value,
            bridge_attachments,
            published_at: ctx.now,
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
    let body = rtk_codec::to_vec(projection)?;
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

/// What a [`WIDENING_CONTROL`] carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Widening {
    projection: rtk_policy::ConsentProjection,
    decision: SignedControllerStatement,
}

/// The projection a control of this module publishes, and the decision that lets it be wider.
fn publication(
    name: &str,
    bytes: &[u8],
) -> Result<(
    rtk_policy::ConsentProjection,
    Option<SignedControllerStatement>,
)> {
    if name == WIDENING_CONTROL {
        let Widening {
            projection,
            decision,
        } = rtk_codec::from_slice(bytes)?;
        return Ok((projection, Some(decision)));
    }
    Ok((rtk_codec::from_slice(bytes)?, None))
}

/// Whether `decision` is the author's own to publish exactly `next` (§12.9 `consent:loosen`): their
/// controllers signed this value for this space, in place of the generation right before it. So it
/// counts once. Whatever was published after that generation, a withdrawal first of all, has taken
/// its place, however late or often the same decision arrives.
fn decided(
    ctx: &Ctx<'_>,
    next: &rtk_policy::ConsentProjection,
    decision: &SignedControllerStatement,
) -> Result<bool> {
    let ControllerStatementBody::DerivativeLoosen { space, base, value } = decision.statement.body
    else {
        return Ok(false);
    };
    Ok(decision.statement.principal == next.principal
        && space == next.space
        && value == next.value
        && base.checked_add(1) == Some(next.cg)
        && crate::governance::counts_at_once(ctx, decision)?)
}

/// A projection of `sender` that was refused still took its generation (§12.9 "Rollback"): what this
/// endpoint holds stays as it is and counts from there on. Otherwise a member that refused one, for
/// want of a controller set it had not read yet, would take an older widening for the next decision.
pub(crate) fn generation_seen(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    body: &SealedBody,
) -> Result<()> {
    let Payload::Control(ControlPayload::Domain { name, body }) = &body.payload else {
        return Ok(());
    };
    if name != CONSENT_CONTROL && name != WIDENING_CONTROL {
        return Ok(());
    }
    let Ok((refused, _)) = publication(name, body) else {
        return Ok(());
    };
    let key = rtk_codec::to_vec(&(space, sender))?;
    let held: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
    match held {
        Some(held)
            if (refused.principal, refused.space) == (sender, space) && refused.cg > held.cg =>
        {
            let cg = refused.cg;
            let held = rtk_policy::ConsentProjection { cg, ..held };
            ctx.tx.put(CONSENT, &key, &held)
        }
        _ => Ok(()),
    }
}

pub(crate) fn apply_consent(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let (value, decision) = publication(name, bytes)?;
    if value.cg == 0
        || value.principal != sender
        || value.space != space
        || value.published_at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let key = rtk_codec::to_vec(&(space, sender))?;
    let mut store = rtk_policy::ProjectionStore::default();
    let old: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
    let allowed = match (&decision, &old) {
        (Some(decision), Some(old)) => {
            old.cg.checked_add(1) == Some(value.cg)
                && value.bridge_attachments == old.bridge_attachments
                && decided(ctx, &value, decision)?
        }
        (Some(_), None) => false,
        (None, Some(old)) => !widens(&value, old),
        (None, None) => true,
    };
    if !allowed {
        return Err(rtk_policy::PolicyError::ProjectionRegressed.into());
    }
    if let Some(old) = old {
        store.accept(old)?;
    }
    store.accept(value.clone())?;
    ctx.tx.put(CONSENT, &key, &value)
}

/// Refuse a decision that the author's own manifest does not cover (§12.9).
fn covered(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    me: PrincipalId,
    value: DerivativeValue,
) -> Result<()> {
    let action = rtk_proto::ConsentAction::Derivatives;
    if value != DerivativeValue::Deny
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
        Some(held) if breadth(value) > breadth(held.value) => Ok(held),
        None if latest_own_projection(ctx, space, me)?.is_some() => {
            Err(Outcome::CasConflict.into())
        }
        _ => Err(Outcome::NotFound.into()),
    }
}

impl Endpoint {
    /// Publish again what this author decided about derivatives of their messages, before others
    /// stop counting it (§3.9, §12.9): the decision stands until they change it. Only `allow`
    /// needs that, because whoever holds no fresh decision assumes `within-space`. One that the
    /// author's manifest no longer covers is left to lapse. A device that is not connected, or has
    /// not read the space to its end, renews nothing: another may have withdrawn the decision.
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
            let half = rtk_types::defaults::CONSENT_FRESHNESS.as_millis() / 2;
            if held.value != DerivativeValue::Allow
                || !record.is_operational()
                || ctx.now.saturating_since(held.published_at).as_millis() < half
            {
                return Ok(None);
            }
            let action = rtk_proto::ConsentAction::Derivatives;
            let covered = crate::consent::decide(ctx, action, &record, me, None)?.is_allow();
            Ok(covered.then_some((record.main_thread, held)))
        }
        let mut renewed = false;
        for space in self.spaces().await? {
            let connected = matches!(
                *client.status().borrow(),
                crate::ClientStatus::Connected { .. }
            );
            if !connected || !self.inner.read_to_end.contains(&space, None) {
                continue;
            }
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
            let ControllerStatementBody::DerivativeLoosen { space, base, value } =
                decision.statement.body
            else {
                return Err(Outcome::Malformed.into());
            };
            // Whoever just recovered this principal waits until nobody objected (§4.6).
            crate::identity_journal::require_high_risk(ctx)?;
            let held = widenable(ctx, space, value)?;
            if held.cg != base {
                return Err(Outcome::CasConflict.into());
            }
            let projection = rtk_policy::ConsentProjection {
                cg: base
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                value,
                published_at: ctx.now,
                ..held
            };
            if !decided(ctx, &projection, &decision)? {
                return Err(Outcome::PolicyDenied.into());
            }
            let thread = crate::space::load(ctx.tx, space)?.main_thread;
            let key = rtk_codec::to_vec(&(space, projection.principal))?;
            ctx.tx.put(WIDENING_QUEUED, &key, &projection.cg)?;
            let body = rtk_codec::to_vec(&Widening {
                projection: projection.clone(),
                decision,
            })?;
            queue_publication(ctx, thread, &projection, WIDENING_CONTROL, body)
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
            let old = latest_own_projection(ctx, space, me)?;
            if old
                .as_ref()
                .is_some_and(|old| breadth(value) > breadth(old.value))
            {
                return Err(Outcome::CeremonyRequired.into());
            }
            let projection = rtk_policy::ConsentProjection {
                principal: me,
                space,
                cg: old
                    .as_ref()
                    .map_or(0, |p| p.cg)
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                value,
                // The general decision is not a bridge decision: the attachments the author's
                // manifest names stay named, and only their own sync changes them.
                bridge_attachments: old
                    .as_ref()
                    .map(|p| p.bridge_attachments.clone())
                    .unwrap_or_default(),
                published_at: ctx.now,
            };
            queue_projection(ctx, record.main_thread, &projection)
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
    if plan.sources.is_empty()
        || plan.sources.len() > 64
        || plan.selection_rule.len() > 1024
        || plan.audience.len() > 1024
    {
        return Err(Outcome::Malformed.into());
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
                    derived_from: body.lineage.derived_from,
                    trust_floor: body.lineage.trust_floor,
                    retention: held.header.statement.retention_class,
                    burn: held.header.statement.burn_class.triggers,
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
    let space = disclosure.space;
    let intent = Signed::sign(
        rtk_proto::DisclosureIntent {
            ledger_id: rtk_proto::LedgerId::from_bytes(ctx.random()),
            attempt_id: rtk_types::AttemptId::from_bytes(ctx.random()),
            space,
            object: DisclosedObject::Space,
            path: disclosure.path,
            recipient_class: disclosure.recipient_class,
            host_operated: disclosure.host_operated,
            actor: ctx.inner.device,
            time: ctx.now,
            expiry: disclosure.expiry,
        },
        ctx.inner.keys().signing(),
    )?;
    crate::effect::record_disclosure(ctx, &intent)?;
    let request = rtk_types::RequestId::from_bytes(ctx.random());
    let effect = rtk_crypto::effect_id(&space, &request, &rtk_codec::to_vec(target)?);
    let key = rtk_crypto::EffectKey::generate(ctx.rng);
    let attempt = Signed::sign(
        rtk_proto::AttemptRecord {
            attempt_id: intent.statement.attempt_id,
            effect_id: effect,
            request_id: request,
            claim_generation: rtk_types::Generation(0),
            effect_class: rtk_types::EffectClass::E1,
            executor: ctx.inner.device,
            time: ctx.now,
            disclosure_ref: Some(intent.statement.ledger_id),
            args_commitment: rtk_proto::ArgsCommitment(rtk_crypto::args_commitment(
                &key,
                disclosure.operation,
                args,
                target,
                &effect,
            )?),
        },
        ctx.inner.keys().signing(),
    )?;
    crate::label_state::record_event(
        ctx,
        space,
        &rtk_proto::EvidenceEvent::Attempt(Box::new(rtk_proto::AttemptEvent::new(
            attempt,
            Some(intent.clone()),
            Default::default(),
        )?)),
    )?;
    let thread = crate::space::load(ctx.tx, space)?.main_thread;
    crate::outbox::queue(
        ctx,
        Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: crate::effect::DISCLOSURE_CONTROL.into(),
                body: rtk_codec::to_vec(&intent)?,
            }),
        ),
    )
}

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
            sources,
            destination,
            thread,
            selection_rule: "explicit immutable source selection".into(),
            audience: BTreeSet::from([ctx.principal()?]),
            projection: true,
        };
        let (payloads, manifest) = prepare(ctx, &plan, true, true)?;
        let has_attachments = !manifest.attachments.is_empty();
        let carrier = if manifest.declassified {
            // This E1 projection queues local state atomically. Its actual signed attempt
            // and intent commit before any queued ciphertext can leave for the other group.
            let expiry = if manifest.host_operated {
                None
            } else {
                manifest
                    .retention
                    .ceiling()
                    .map(|ceiling| ctx.now.saturating_add(ceiling))
            };
            Some(disclose_locally(
                ctx,
                LocalDisclosure {
                    space: source,
                    path: DisclosurePath::Projection,
                    recipient_class: RecipientClass::NamedSink,
                    host_operated: manifest.host_operated,
                    expiry,
                    operation: "projection",
                },
                &plan,
                &destination,
            )?)
        } else {
            None
        };
        ctx.tx.put(
            "fork-source-selection",
            &rtk_codec::to_vec(&(destination, source))?,
            &plan,
        )?;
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
                .put(FORK_ATTACHMENTS, &fork_attachment_key(destination, id), &id)?;
        }
        if let Some(carrier) = carrier {
            ctx.tx.put("fork-disclosure-carrier", &id.0, &carrier)?;
        }
        for source in &plan.sources {
            track_draft(ctx, id, *source)?;
        }
        last = Some(id);
    }
    last.ok_or_else(|| Outcome::Malformed.into())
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
    let hashes: Vec<_> = compose
        .attachments
        .iter()
        .map(|a| a.attachment.sealed.ciphertext_hash)
        .collect();
    let files = rtk_proto::ProjectionEnd::files(binding.opening, &hashes)?;
    compose.state_change = Some((
        rtk_proto::StateChange::FollowBurn { grant, files },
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
    let mut key = seq_key(copy.space, copy.seq);
    key.extend_from_slice(&id.0);
    ctx.tx.put(SOURCE, &key, &id)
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
    let Some(rtk_proto::StateChange::FollowBurn { files, .. }) = header.claimed_state_change else {
        return Err(Outcome::Malformed.into());
    };
    if !sources.is_empty() {
        let binding = manifest.statement.binding.ok_or(Outcome::Malformed)?;
        let condition = binding.grant(sources).map_err(|_| Outcome::Malformed)?;
        rtk_proto::ProjectionEnd::check_grant(&header, condition)
            .map_err(|_| Outcome::Malformed)?;
        let hashes: Vec<_> = manifest
            .statement
            .attachments
            .iter()
            .map(|a| a.ciphertext_hash)
            .collect();
        if rtk_proto::ProjectionEnd::files(binding.opening, &hashes)? != files {
            return Err(Outcome::Malformed.into());
        }
        if !hashes.is_empty() {
            ctx.tx.put(FILES, &key, &(binding.opening, hashes))?;
        }
    } else if manifest.statement.binding.is_some() {
        return Err(Outcome::Malformed.into());
    } else {
        // Until the sealed provenance arrives no reader can check this grant.
        ctx.tx.put(UNCONFIRMED, &key, &())?;
    }
    for source in sources {
        record_copy(ctx, *source, reference)?;
        // The source's space may have caught up first.
        if crate::facts::proven(ctx.tx, *source)? {
            ctx.tx
                .put(LATE, &seq_key(arrival.space, arrival.seq), &reference)?;
            ask_burn(ctx, reference)?;
        }
    }
    if let Some(first) = sources.first() {
        let key = [
            first.space.as_bytes().to_vec(),
            seq_key(reference.space, reference.seq),
        ]
        .concat();
        let copy = ProjectionCopy {
            message: reference,
            sources: sources.clone(),
        };
        ctx.tx.put("projection-inventory", &key, &copy)?;
        // Routing metadata survives a local deletion. A device that never
        // held the original can still get the one permitted answer.
        let binding = manifest.statement.binding.ok_or(Outcome::Malformed)?;
        let at = seq_key(reference.space, reference.seq);
        if !ctx.tx.exists(WATCH, &at)? && !ctx.tx.exists(VERIFIED, &at)? {
            ctx.tx.put(WATCH, &at, &(copy, binding))?;
            // A shared host sees both deliveries and the original references
            // in a query. Spread the first check independently per reader.
            let delay = DurationMs::from_millis(5_000 + u64::from_be_bytes(ctx.random()) % 55_000);
            schedule(ctx.tx, &at, ctx.now.saturating_add(delay))?;
        }
    }
    ctx.tx
        .put(MANIFEST, &seq_key(reference.space, reference.seq), manifest)
}

fn prepare(
    ctx: &mut Ctx<'_>,
    plan: &ExportSelection,
    with_attachments: bool,
    new_fork: bool,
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
    let members = crate::space::roster(ctx, plan.destination)?;
    // A third party's relationship to the source operator needs the operator inventory
    // supplied by the service assembler. Unknown provenance cannot be asserted independent.
    if members
        .iter()
        .any(|m| matches!(m.key_custody, rtk_types::KeyCustody::OperatedBy(_)))
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let audience: BTreeSet<_> = members.iter().map(|m| m.principal).collect();
    if audience != plan.audience {
        return Err(Outcome::PolicyInputStale.into());
    }
    let open = dest.group.is_transparent();
    let host_operated = open
        || members
            .iter()
            .any(|m| m.client_class == rtk_types::ClientClass::HostTrusting);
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
        // Only what people say is copied, and a summary of it. The kinds that stay sealed in every
        // space (§6.2) hold secrets, and the space's state and keys.
        let summary = matches!(&body.payload, Payload::Control(ControlPayload::Domain { name, .. })
            if name == rtk_delivery::SUMMARY_CONTROL);
        if !summary && !rtk_proto::travels_clear(&held.header.statement.kind) {
            return Err(Outcome::PolicyDenied.into());
        }
        // Blob adapters re-key attachments before composition; never copy their space keys.
        if body.has_timed_attachments() || (!with_attachments && !body.attachments.is_empty()) {
            return Err(Outcome::CapabilityAbsent.into());
        }
        attachment_count += body.attachments.len();
        if attachment_count > 64 {
            return Err(Outcome::Malformed.into());
        }
        attachments.extend(body.attachments.iter().map(crate::AttachmentInfo::of));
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
        let retention =
            crate::space_management::message_envelope(ctx.tx, &record, &held.header.statement)?
                .retention;
        classes.push(rtk_retention::derivatives::SourceClass {
            source: *reference,
            sequenced_at: held.annotation.statement.delivered_at,
            burn: held.header.statement.burn_class,
            retention,
        });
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
    let (triggers, retention) = rtk_retention::derivatives::inherit(&classes, at)?;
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
    let binding = rtk_proto::ProjectionBinding {
        salt: ctx.random(),
        opening: ctx.random(),
        sequencer: crate::sequencer::key(ctx, source)?,
    };
    let manifest = ProjectionManifest { binding:Some(binding), selection: plan.clone(), projector: ctx.inner.device, source_policy: record.policy.generation, destination_policy: dest.policy.generation, retention, burn,
        at: ctx.now, content_digest: rtk_proto::tagged_digest("ratatoskr.sdk.derivative-content", &payloads)?, attachments, declassified: weaker, host_operated,
        limitation: "The projector is a declassification authority. Recipients cannot detect leaks of excluded source content.".into() };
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
                let binding = manifest.binding.ok_or(Outcome::Malformed)?;
                let copy = carry(ctx, manifest, payloads, permit.space, event)?;
                let mut compose =
                    Compose::new(plan.destination, plan.thread, Payload::External(copy));
                compose.attachments = attachments;
                bind_burn(binding, &mut compose, &plan.sources)?;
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

/// What `author` last published in `space` about derivatives of its messages.
pub(crate) fn projection(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    author: PrincipalId,
) -> Result<Option<rtk_policy::ConsentProjection>> {
    tx.get(CONSENT, &rtk_codec::to_vec(&(space, author))?)
}

/// Hold a queued copy to the burns of its source until it leaves (§8.8).
pub(crate) fn track_draft(ctx: &Ctx<'_>, id: OutboxId, source: MessageRef) -> Result<()> {
    let mut key = seq_key(source.space, source.seq);
    key.extend_from_slice(&id.0);
    ctx.tx.put(SOURCE, &key, &id)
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
    if let Some((copy, event)) = unnamed(body)? {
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

impl Endpoint {
    /// Finish attachment-bearing fork drafts after publishing the new space (§6.6, §7.9).
    /// The durable outbox hold prevents sending source keys or incomplete copies. A restart
    /// retries ciphertext uploads, then rechecks source consent, authority and burn before
    /// atomically replacing the draft with fresh destination keys and releasing the hold.
    pub async fn complete_fork_attachments<B: crate::BlobTransport>(
        &self,
        destination: SpaceId,
        max_attachment_bytes: u64,
        blobs: &B,
    ) -> Result<()> {
        let ids = self
            .run(move |ctx| {
                ctx.tx
                    .scan::<OutboxId>(FORK_ATTACHMENTS, destination.as_bytes())
            })
            .await?;
        let mut failure = None;
        for (key, id) in ids {
            let held = self
                .run(move |ctx| {
                    let retry: Option<(u32, rtk_types::Timestamp, rtk_types::Timestamp, Outcome)> =
                        ctx.tx.get("fork-copy-retry", &id.0)?;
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
                .complete_fork_attachment(destination, id, max_attachment_bytes, blobs)
                .await
            {
                let reason = rtk_types::HasOutcome::outcome(&error);
                failure.get_or_insert(reason.clone());
                self.run_changed(move |ctx| {
                    let (attempts, started, _, _) = ctx
                        .tx
                        .get::<(u32, rtk_types::Timestamp, rtk_types::Timestamp, Outcome)>(
                            "fork-copy-retry",
                            &id.0,
                        )?
                        .unwrap_or((0, ctx.now, ctx.now, reason.clone()));
                    let attempts = attempts.saturating_add(1);
                    let retry =
                        ctx.retry_after(crate::handling::policy(ctx)?, attempts, started)?;
                    match retry {
                        rtk_delivery::RetryDecision::RetryAt(due) => ctx.tx.put(
                            "fork-copy-retry",
                            &id.0,
                            &(attempts, started, due, reason),
                        )?,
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
                            ctx.tx.delete(FORK_ATTACHMENTS, &key)?;
                            ctx.tx.delete("fork-copy-retry", &id.0)?;
                        }
                    }
                    Ok(())
                })
                .await?;
            }
        }
        failure.map_or(Ok(()), |outcome| Err(outcome.into()))
    }

    async fn complete_fork_attachment<B: crate::BlobTransport>(
        &self,
        destination: SpaceId,
        id: OutboxId,
        max_attachment_bytes: u64,
        blobs: &B,
    ) -> Result<()> {
        let plan = self
            .run(move |ctx| {
                let key = fork_attachment_key(destination, id);
                let entry = crate::outbox::load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
                if matches!(entry.state, crate::outbox::EntryState::Failed(_)) {
                    ctx.tx.delete(FORK_ATTACHMENTS, &key)?;
                    return Ok(None);
                }
                if !matches!(entry.state, crate::outbox::EntryState::Queued) {
                    return Err(Outcome::CasConflict.into());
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
                Ok(Some(plan))
            })
            .await?;
        let Some(plan) = plan else {
            return Ok(());
        };
        let attachments = self
            .copy_export_attachments(&plan, max_attachment_bytes, blobs)
            .await?;
        self.run_changed(move |ctx| {
            let key = fork_attachment_key(destination, id);
            if !ctx.tx.exists(FORK_ATTACHMENTS, &key)? {
                return Ok(());
            }
            let mut entry =
                crate::outbox::load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if let crate::outbox::EntryState::Failed(outcome) = &entry.state {
                return Err(outcome.clone().into());
            }
            if !matches!(entry.state, crate::outbox::EntryState::Queued) {
                return Err(Outcome::CasConflict.into());
            }
            let bytes = crate::outbox::pending_body(ctx.tx, &entry)?;
            let mut body = crate::store::stored_body(&bytes)?;
            send_check(ctx, &body.payload)?;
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
            let opening = manifest.binding.ok_or(Outcome::Malformed)?.opening;
            if content.manifest.statement.is_without_source() {
                ctx.tx.delete(
                    PROVENANCE,
                    &unnamed_key(destination, &content.manifest.statement, &event)?,
                )?;
            }
            *value = carry(ctx, manifest, content.payloads, source, event)?;
            body.attachments = attachments.into_iter().map(|a| a.attachment).collect();
            let Some(rtk_proto::StateChange::FollowBurn { files, .. }) =
                &mut entry.meta.claimed_state_change
            else {
                return Err(Outcome::HeaderMismatch.into());
            };
            let hashes: Vec<_> = body
                .attachments
                .iter()
                .map(|a| a.sealed.ciphertext_hash)
                .collect();
            *files = rtk_proto::ProjectionEnd::files(opening, &hashes)?;
            let (_, bytes) = body.to_plaintext(&[])?;
            crate::outbox::replace_queued_body(ctx.tx, &entry, &bytes)?;
            ctx.tx.delete("fork-copy-retry", &id.0)?;
            ctx.tx.delete(FORK_ATTACHMENTS, &key)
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
                attachments.push(
                    self.prepare_attachment(
                        selection.destination,
                        std::io::Cursor::new(bytes),
                        info.name,
                        info.media_type,
                        max_attachment_bytes,
                        blobs,
                    )
                    .await?,
                );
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
    Ok(tx
        .get::<Timestamp>(CHECKED, key)?
        .is_some_and(|at| at.is_fresh(now, rtk_types::defaults::BURN_SYNC_MAX_STALENESS))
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
        Err(error) => tracing::warn!(outcome=%error.outcome(),"unreadable copy retry"),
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
        schedule(ctx.tx, &key, ctx.now)?;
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
fn ready_burns(ctx: &mut Ctx<'_>) -> Result<Vec<(Vec<u8>, MessageRef)>> {
    let mut ready = Vec::new();
    // Index outstanding rows from before the due-time queue once.
    if !ctx.tx.exists(POLL, BURN_ORDER.as_bytes())? {
        for key in ctx.tx.keys_after(BURNS, &[], &[], usize::MAX)? {
            let due = retry_for(ctx.tx, &key).0.as_millis();
            ctx.tx.put(BURN_ORDER, &order_key(&key, due), &due)?;
        }
        ctx.tx.put(POLL, BURN_ORDER.as_bytes(), &())?;
    }
    while ready.len() < 8 {
        let Some(ordered) = ctx.tx.keys_after(BURN_ORDER, &[], &[], 1)?.pop() else {
            break;
        };
        let Some((stamp, key)) = ordered.split_first_chunk::<8>() else {
            ctx.tx.delete(BURN_ORDER, &ordered)?;
            continue;
        };
        if u64::from_be_bytes(*stamp) > ctx.now.as_millis() {
            break;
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
            Err(error) => tracing::warn!(outcome=%error.outcome(),"projection burn deferred"),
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
    if let Some((opening, hashes)) = ctx.tx.get::<([u8; 16], Vec<[u8; 32]>)>(FILES, &prefix)? {
        let held = crate::receive::held(ctx.tx, source)?;
        if held.reference() == source
            && matches!(
                held.header.statement.claimed_state_change,
                Some(rtk_proto::StateChange::FollowBurn { .. })
            )
        {
            ctx.tx.put(
                REMOVE,
                &prefix,
                &rtk_broker::wire::RemoveProjectionFiles {
                    opening,
                    seq: source.seq,
                    header: held.header,
                    hashes,
                },
            )?;
        }
        ctx.tx.delete(FILES, &prefix)?;
    }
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
    if let Some(old) = tx.get::<u64>(LAST, key)? {
        tx.delete(ORDER, &order_key(key, old))?;
        tx.delete(LAST, key)?;
    }
    Ok(())
}

fn unwatch(tx: &crate::store::Tx<'_>, key: &[u8]) -> Result<()> {
    unschedule(tx, key)?;
    tx.delete(WATCH, key)
}

fn next_check(at: Timestamp) -> Timestamp {
    let third = rtk_types::defaults::BURN_SYNC_MAX_STALENESS.as_millis() / 3;
    at.saturating_add(DurationMs::from_millis(third + 1))
}

fn schedule(tx: &crate::store::Tx<'_>, key: &[u8], due: Timestamp) -> Result<()> {
    unschedule(tx, key)?;
    let stamp = due.as_millis();
    tx.put(LAST, key, &stamp)?;
    tx.put(ORDER, &order_key(key, stamp), &stamp)
}

fn due_copies<T: Serialize + serde::de::DeserializeOwned>(
    tx: &crate::store::Tx<'_>,
    now: Timestamp,
) -> Result<Vec<T>> {
    let mut copies = Vec::new();
    for ordered in tx.keys_after(ORDER, &[], &[], 32)? {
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
                tracing::warn!(outcome=%error.outcome(),"projection watch deferred");
                schedule(tx, key, next_check(now))?;
            }
        }
    }
    Ok(copies)
}

/// Advance the cursor before network I/O. An interrupted pass leaves its
/// requests intact and sees them again after wrapping.
fn next_page<T: Serialize + serde::de::DeserializeOwned>(
    tx: &crate::store::Tx<'_>,
    queue: &str,
) -> Result<Vec<(Vec<u8>, T)>> {
    let after = tx.get::<Vec<u8>>(POLL, queue.as_bytes())?;
    let mut keys = tx.keys_after(queue, &[], after.as_deref().unwrap_or_default(), 8)?;
    if keys.is_empty() && after.is_some() {
        keys = tx.keys_after(queue, &[], &[], 8)?;
    }
    if let Some(key) = keys.last() {
        tx.put(POLL, queue.as_bytes(), key)?;
    }
    let mut page = Vec::new();
    for key in keys {
        match tx.require(queue, &key, "projection file cleanup") {
            Ok(files) => page.push((key, files)),
            Err(error) => {
                tracing::warn!(outcome=%error.outcome(),"projection file cleanup deferred")
            }
        }
    }
    Ok(page)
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
                schedule(ctx.tx, &key, next_check(ctx.now))?;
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
            let proof = rtk_proto::ProjectionProof {
                answer: reply.end,
                opening: binding.opening,
            };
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
                        if !at.is_fresh(ctx.now, rtk_types::defaults::BURN_SYNC_MAX_STALENESS)
                            || ctx
                                .tx
                                .get::<Timestamp>(CHECKED, &key)?
                                .is_some_and(|old| old > at)
                        {
                            ctx.tx.put(UNCONFIRMED, &key, &())?;
                            return Ok(None);
                        }
                        ctx.tx.put(CHECKED, &key, &at)?;
                        schedule(ctx.tx, &key, next_check(at))?;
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
        let copies = self
            .endpoint
            .run(|ctx| {
                if let Some(at) = ctx.tx.get::<Timestamp>(POLL, &[])?
                    && at <= ctx.now
                    && at.saturating_add(DurationMs::from_secs(2)) > ctx.now
                {
                    return Ok(Vec::new());
                }
                let batch = due_copies::<Watch>(ctx.tx, ctx.now)?;
                if !batch.is_empty() {
                    ctx.tx.put(POLL, &[], &ctx.now)?;
                }
                Ok(batch)
            })
            .await?;
        let deadline = tokio::time::Instant::now() + ROUND;
        let mut checks = futures::stream::iter(copies)
            .map(|copy| self.check_copy(copy, deadline))
            .buffer_unordered(8);
        while let Some(result) = checks.next().await {
            if let Err(error) = result {
                tracing::debug!(outcome=%error.outcome(),"projection check deferred");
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

    /// Bound source checks, retries and file removals independently (§8.5, §8.8).
    /// A timeout may lose an acknowledgment. The durable target remains for
    /// the next pass and a confirmed burn removes it in the feed transaction.
    pub async fn burn_copies(&self) -> Result<usize> {
        self.poll_copies().await?;
        let waiting = self.endpoint.run(ready_burns).await?;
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
                Err(_) => continue,
                Ok(Ok(new)) => {
                    burned += usize::from(new);
                    self.endpoint.run(move |ctx| retire_burn(ctx, &key)).await?;
                }
                Ok(Err(error)) => {
                    tracing::debug!(outcome=%error.outcome(),"projection deletion deferred");
                }
            }
        }
        let deadline = tokio::time::Instant::now() + ROUND;
        let files = self
            .endpoint
            .run(|ctx| {
                let mut active = Vec::new();
                for (key, files) in
                    next_page::<rtk_broker::wire::RemoveProjectionFiles>(ctx.tx, REMOVE)?
                {
                    match participating(ctx.tx, files.header.statement.space) {
                        Ok(true) => active.push((key, files)),
                        Ok(false) => continue,
                        Err(error) => tracing::warn!(outcome=%error.outcome(),"projection file cleanup deferred"),
                    }
                }
                Ok(active)
            })
            .await?;
        let removals = files.into_iter().map(|(key, request)| async move {
            let answer = tokio::time::timeout_at(
                deadline,
                self.request::<_, rtk_broker::wire::Accepted>(&request, ROUND),
            )
            .await;
            (key, answer)
        });
        for (key, answer) in futures::future::join_all(removals).await {
            let Ok(answer) = answer else {
                continue;
            };
            match answer {
                Ok(_) => {
                    self.endpoint
                        .run(move |ctx| ctx.tx.delete(REMOVE, &key))
                        .await?
                }
                Err(error) => {
                    tracing::debug!(outcome=%error.outcome(),"projection file cleanup deferred");
                }
            }
        }
        Ok(burned)
    }
}

/// Traverse on disk so an adversarial derivative graph cannot exhaust the stack or memory.
pub(crate) fn burn_sources(ctx: &Ctx<'_>, source: MessageRef) -> Result<()> {
    const WORK: &str = "derivative-burn-work";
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
        let mut after = None;
        loop {
            let rows = ctx
                .tx
                .scan_after::<OutboxId>(SOURCE, &prefix, after.as_deref(), 64)?;
            if rows.is_empty() {
                break;
            }
            for (key, id) in rows {
                crate::outbox::burn_derived_draft(ctx, id)?;
                after = Some(key);
            }
        }
    }
    Ok(())
}

/// A queued export is checked again immediately before it is encrypted or transmitted.
pub(crate) fn send_check(ctx: &mut Ctx<'_>, payload: &Payload) -> Result<()> {
    if let Payload::Control(ControlPayload::Domain { name, body }) = payload
        && name == CONSENT_CONTROL
    {
        // Written while this device was away, and withdrawn from another meanwhile. With the same
        // generation it goes out and loses the race for it, which its author is told.
        let next: rtk_policy::ConsentProjection = rtk_codec::from_slice(body)?;
        let key = rtk_codec::to_vec(&(next.space, next.principal))?;
        let held: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
        let Some(held) = held.filter(|held| next.cg > held.cg) else {
            return Ok(());
        };
        if widens(&next, &held) {
            return Err(Outcome::PolicyDenied.into());
        }
        if restores(ctx, &next, &held)? {
            // What else it takes back still goes out, without the bridge.
            let thread = crate::space::load(ctx.tx, next.space)?.main_thread;
            carry_lost_tightening(ctx, thread, body)?;
            return Err(Outcome::PolicyDenied.into());
        }
        return Ok(());
    }
    if let Payload::Control(ControlPayload::Domain { name, body }) = payload
        && name == WIDENING_CONTROL
    {
        // Do not send a decision whose base another device already replaced.
        let Widening {
            projection,
            decision,
        } = rtk_codec::from_slice(body)?;
        let key = rtk_codec::to_vec(&(projection.space, projection.principal))?;
        let held: Option<rtk_policy::ConsentProjection> = ctx.tx.get(CONSENT, &key)?;
        return match decision.statement.body {
            ControllerStatementBody::DerivativeLoosen { base, .. }
                if held.as_ref().is_some_and(|held| held.cg == base) =>
            {
                Ok(())
            }
            _ => Err(Outcome::PolicyDenied.into()),
        };
    }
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
    )?;
    let mut projections = rtk_policy::ProjectionStore::default();
    if let Some(projection) = ctx
        .tx
        .get(CONSENT, &rtk_codec::to_vec(&(reference.space, author))?)?
    {
        projections.accept(projection)?;
    }
    let decision = if within_space {
        let published = projections
            .fresh(
                author,
                reference.space,
                ctx.now,
                rtk_types::defaults::CONSENT_FRESHNESS,
            )
            .ok_or(SdkError::Outcome(Outcome::PolicyStaleSyncRequired))?;
        rtk_policy::evaluate_within_space_derivative(
            body.derivative_policy.project,
            published.value,
        )
    } else {
        rtk_policy::evaluate_derivative_export_kind(
            ctx.now,
            author,
            reference.space,
            &body.derivative_policy,
            &projections,
            kind,
            None,
            rtk_types::defaults::CONSENT_FRESHNESS,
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
    if body.derivative_policy.quote == DerivativeValue::Deny {
        return Err(Outcome::QuoteDeniedByAuthor.into());
    }
    let author = crate::reshare::decides(body, author)?;
    let record = crate::space::load(ctx.tx, reference.space)?;
    let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
        .ok_or(Outcome::NotFound)?;
    source_gate(ctx, &held)?;
    crate::governance::derivative_narrowing_gate(
        ctx,
        &record,
        author,
        held.header.statement.thread,
    )?;
    if let Some(projection) = ctx.tx.get::<rtk_policy::ConsentProjection>(
        CONSENT,
        &rtk_codec::to_vec(&(reference.space, author))?,
    )? {
        if !projection.is_fresh(ctx.now, rtk_types::defaults::CONSENT_FRESHNESS) {
            return Err(Outcome::PolicyStaleSyncRequired.into());
        }
        if projection.value == DerivativeValue::Deny {
            return Err(Outcome::QuoteDeniedByAuthor.into());
        }
    }
    Ok(())
}

#[test]
fn a_backlog_cannot_extend_a_source_check() {
    let db =
        crate::store::Db::new(rtk_store::EndpointStore::in_memory().unwrap(), [29; 32]).unwrap();
    db.txn(|tx| {
        let now = Timestamp::from_millis(1_000_000);
        for index in 1_u64..=3608 {
            tx.put(WATCH, &index.to_be_bytes(), &index)?;
            schedule(tx, &index.to_be_bytes(), Timestamp::UNIX_EPOCH)?;
        }
        let last = 3608_u64.to_be_bytes();
        tx.put(CHECKED, &last, &Timestamp::from_millis(99_999))?;
        assert!(!fresh_check(tx, &last, now)?);
        for _ in 0..112 {
            let batch = due_copies::<u64>(tx, now)?;
            assert_eq!(batch.len(), 32);
            for id in batch {
                schedule(tx, &id.to_be_bytes(), next_check(now))?;
            }
        }
        assert!(!fresh_check(tx, &last, now)?);
        assert_eq!(*due_copies::<u64>(tx, now)?.last().unwrap(), 3608);
        tx.put(CHECKED, &last, &now)?;
        assert!(fresh_check(tx, &last, now)?);
        Ok(())
    })
    .unwrap();
}

/// Eight persistent refusals cannot monopolize later passes. Leave the first
/// page intact across the transaction boundary as the worker does on refusal.
#[test]
fn eight_deferred_projection_deletions_do_not_starve_the_ninth() {
    let db =
        crate::store::Db::new(rtk_store::EndpointStore::in_memory().unwrap(), [28; 32]).unwrap();
    db.txn(|tx| {
        for position in 1_u64..=9 {
            tx.put(REMOVE, &position.to_be_bytes(), &position)?;
        }
        Ok(())
    })
    .unwrap();
    let next = || {
        db.txn(|tx| next_page::<u64>(tx, REMOVE))
            .unwrap()
            .into_iter()
            .map(|(_, v)| v)
            .collect::<Vec<_>>()
    };
    assert_eq!(next(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(next(), vec![9]);
    assert_eq!(next(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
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
            schedule(tx, &key, next_check(checked))?;
        }
        assert_eq!(due_copies::<u64>(tx, now)?, [3, 2]);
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
