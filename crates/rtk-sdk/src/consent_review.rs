//! The reviewed version of an agent's consent manifest (PRD §12.9, §25 F3): the reference manifest
//! a new agent starts from, and the renewal of its allowances while a person's review is current.
//!
//! Every `allow` lasts at most 30 days. The rules a controller-signed version allowed are issued
//! again without a person for 90 days after its review; then they lapse and each action falls
//! back to its default. A rule the agent's device narrowed since is no longer a reviewed one, so
//! no renewal gives back what a narrowing took.

use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};
use rtk_policy::AgentConsentPolicy;
use rtk_proto::{
    ConsentDecision, ConsentManifest, ConsentRule, ControllerStatementBody,
    SignedControllerStatement,
};
use rtk_types::{DurationMs, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

const REVIEW: &[u8] = b"consent-review";
/// How long a reviewed version's allowances are issued again.
const REVIEW_CURRENT: DurationMs = DurationMs::from_days(90);
/// The longest an allowance lasts.
const ALLOWANCE: DurationMs = DurationMs::from_days(30);
/// How long before an allowance lapses it is issued again.
const RENEW_AHEAD: DurationMs = DurationMs::from_days(10);

/// How long before a review is needed a person is told.
const REVIEW_NOTICE: DurationMs = DurationMs::from_days(14);

/// Which decision the manifest in force still says, however often its allowances were issued
/// again since: a replacement a controller signed against that decision applies to it.
const DECISION: &[u8] = b"consent-decision";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Decision {
    /// The version in force when this was written. Any other change raises the version, and then
    /// this says nothing any more.
    version: u64,
    /// The first version that differs from it by nothing but the ends of its allowances.
    since: u64,
    /// Whether that one is the release's reference manifest or holds nothing but blocks, so that
    /// nobody decided here what this principal accepts.
    reference: bool,
}

/// The controller-signed version whose allowances this endpoint may have issued again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentReview {
    /// When a controller signed the version.
    pub reviewed_at: Timestamp,
    /// The allowances it granted, as last issued. A bridge opt-in is never issued again (F3).
    pub issued: Vec<ConsentRule>,
}

impl ConsentReview {
    /// When the review stops being current and the allowances are no longer issued again.
    pub fn due(&self) -> Timestamp {
        self.reviewed_at.saturating_add(REVIEW_CURRENT)
    }
}

/// The manifest in force as its operator reviews it.
#[derive(Clone, Debug)]
pub struct ConsentUnderReview {
    pub manifest: ConsentManifest,
    /// The rules that accept more than the reference manifest does.
    pub loosenings: Vec<ConsentRule>,
    /// The operator's lists.
    pub policy: Option<AgentConsentPolicy>,
    /// The last review, if a controller ever signed the version in force.
    pub review: Option<ConsentReview>,
}

/// Whether an allowance may be issued again. A bridge opt-in never is (F3).
fn renewable(rule: &ConsentRule) -> bool {
    rule.decision() == ConsentDecision::Allow && rule.bridge().is_none()
}

/// `rule` with another end.
fn at(rule: &ConsentRule, expiry: Option<Timestamp>) -> Option<ConsentRule> {
    ConsentRule::new(
        rule.subject().clone(),
        rule.action(),
        rule.decision(),
        rule.ceiling(),
        rule.scope(),
        // Every allowance has an end; the earliest one stands for "whichever".
        expiry.or(Some(Timestamp::UNIX_EPOCH)),
        rule.reveal(),
        rule.bridge().cloned(),
        rule.derivative().cloned(),
    )
    .ok()
}

/// The version `statement` puts in force, signed by this principal's controllers at their use
/// threshold and within the bound every allowance has.
fn signed_version<'a>(
    ctx: &Ctx<'_>,
    statement: &'a SignedControllerStatement,
) -> Result<&'a ConsentManifest> {
    let ControllerStatementBody::ConsentReplace(next) = statement.statement.body.opened() else {
        return Err(Outcome::PolicyDenied.into());
    };
    if reference(ctx)?.is_none() {
        return Err(Outcome::PolicyDenied.into());
    }
    let principal = ctx.principal()?;
    if statement.statement.principal != principal || next.principal != principal {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    crate::governance::require_use_threshold(ctx, statement)?;
    crate::governance::bridge_signer(ctx, statement)?;
    bounded(ctx, next, ctx.now)?;
    Ok(next)
}

fn is_agent(ctx: &Ctx<'_>) -> Result<bool> {
    Ok(ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Agent)
}

/// Refuse an agent's bridge opt-in that F3 does not allow.
pub(crate) fn bounded_opt_in(
    ctx: &Ctx<'_>,
    target: &rtk_proto::BridgeTarget,
    expiry: Timestamp,
) -> Result<()> {
    if is_agent(ctx)? && !rtk_policy::agent_opt_in_bounded(target, expiry, ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Refuse an agent's version, decided `at`, with an allowance that lasts longer than one may (F3). A
/// person sets their own ends.
fn bounded(ctx: &Ctx<'_>, next: &ConsentManifest, at: Timestamp) -> Result<()> {
    if !is_agent(ctx)? {
        return Ok(());
    }
    let bound = at.saturating_add(ALLOWANCE);
    if next.rules.iter().any(|rule| {
        rule.decision() == ConsentDecision::Allow
            && rule.expiry().is_none_or(|expiry| expiry > bound)
    }) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Refuse a version that was not made from `held`.
fn follows(held: &ConsentManifest, next: &ConsentManifest) -> Result<()> {
    if next.base_version != Some(held.version) || next.version != held.version.saturating_add(1) {
        return Err(Outcome::CasConflict.into());
    }
    Ok(())
}

/// Whether `new` says what `old` says, with other ends of its allowances.
fn restates(old: &ConsentManifest, new: &ConsentManifest) -> bool {
    old.rules.len() == new.rules.len()
        && old.rules.iter().zip(&new.rules).all(|(old, new)| {
            old == new || renewable(old) && at(old, new.expiry()).as_ref() == Some(new)
        })
}

/// A reference rule issued independently on two devices can have different
/// end dates. Compare both narrowings to the later end, so the earlier
/// end still wins. This base is never installed.
pub(crate) fn align_expiries(base: &mut ConsentManifest, held: &ConsentManifest) {
    for rule in base.rules.iter_mut().filter(|r| renewable(r)) {
        if let Some(later) = held
            .rules
            .iter()
            .filter(|candidate| {
                candidate.expiry() > rule.expiry()
                    && at(rule, candidate.expiry()).as_ref() == Some(*candidate)
            })
            .max_by_key(|r| r.expiry())
        {
            *rule = later.clone();
        }
    }
}

/// Carry only a signed reissue of the same allowances, never a new review
/// date or a replacement that would require the journal's objection window.
pub(crate) fn repeat_issue(
    ctx: &Ctx<'_>,
    set: &rtk_proto::ControllerSet,
    statement: &SignedControllerStatement,
) -> Result<bool> {
    let ControllerStatementBody::ConsentReplace(next) = statement.statement.body.opened() else {
        return Err(Outcome::PolicyDenied.into());
    };
    let Some(held) = crate::ops::consent_config(ctx.tx)?.0 else {
        return Ok(false);
    };
    if next.version <= held.version {
        return Ok(true);
    }
    follows(&held, next)?;
    if !is_agent(ctx)?
        || statement.statement.principal != ctx.principal()?
        || next.principal != held.principal
        || !restates(&held, next)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::governance::require_use_from(ctx, set, statement)?;
    bounded(ctx, next, statement.statement.signed_at.min(ctx.now))?;
    crate::identity_bindings::retain_manifest(ctx, &held)?;
    if let Some(mut review) = review(ctx)? {
        review.issued = held
            .rules
            .iter()
            .zip(&next.rules)
            .filter(|(old, _)| review.issued.contains(old))
            .map(|(_, new)| new.clone())
            .collect();
        ctx.tx.put(kind::SINGLETON, REVIEW, &review)?;
    }
    issue(ctx, Some(&held), next)?;
    rtk_env::log::note!(
        Change,
        rtk_env::log::Step::Consent,
        "applied signed expiry changes from another device",
        from = held.version,
        to = next.version
    );
    Ok(true)
}

/// Put `next` in force, which says what `held` said with other ends, or is the first version.
fn issue(ctx: &Ctx<'_>, held: Option<&ConsentManifest>, next: &ConsentManifest) -> Result<()> {
    crate::consent::changing(ctx)?;
    let decision = match held {
        Some(held) => Decision {
            version: next.version,
            ..decision(ctx, held)?
        },
        None => Decision {
            version: next.version,
            since: next.version,
            reference: reference(ctx)?.is_some_and(|reference| restates(&reference, next)),
        },
    };
    ctx.tx.put(kind::SINGLETON, DECISION, &decision)?;
    ctx.tx.put(kind::SINGLETON, b"consent-manifest", next)
}

fn decision(ctx: &Ctx<'_>, held: &ConsentManifest) -> Result<Decision> {
    let recorded: Option<Decision> = ctx.tx.get(kind::SINGLETON, DECISION)?;
    Ok(recorded
        .filter(|decision| decision.version == held.version)
        .unwrap_or(Decision {
            version: held.version,
            since: held.version,
            reference: false,
        }))
}

/// A controller can only widen the exact version it signed against. Keep
/// a withdrawal pending across expiry-only renewals if it still only narrows.
pub(crate) fn replacement(ctx: &Ctx<'_>, signed: &ConsentManifest) -> Result<ConsentManifest> {
    if signed.principal != ctx.principal()? {
        return Err(Outcome::CasConflict.into());
    }
    bounded(ctx, signed, ctx.now)?;
    let Some(mut held) = crate::ops::consent_config(ctx.tx)?.0 else {
        if signed.base_version.unwrap_or(0) != 0 || signed.version != 1 {
            return Err(Outcome::CasConflict.into());
        }
        return Ok(signed.clone());
    };
    let decision = decision(ctx, &held)?;
    let applies = decision.reference
        || signed
            .base_version
            .is_some_and(|base| (decision.since..=held.version).contains(&base));
    if !applies {
        return Err(Outcome::CasConflict.into());
    }
    if signed.base_version == Some(held.version) {
        if signed.version <= held.version {
            return Err(Outcome::CasConflict.into());
        }
        return Ok(signed.clone());
    }
    let mut next = signed.clone();
    next.base_version = Some(held.version);
    // A newly linked device may have seen fewer renewals. Do not renumber a
    // valid withdrawal backwards and strand the controller's next edit.
    next.version = signed
        .version
        .max(held.version.checked_add(1).ok_or(Outcome::CasConflict)?);
    // Removing contact permission returns to ask or deny. An intervening
    // renewal cannot keep strangers admitted against the controller's will.
    held.rules.retain(|r| {
        r.action() != rtk_proto::ConsentAction::Contact
            || r.decision() != ConsentDecision::Allow
            || next.rules.iter().any(|n| n.action() == r.action())
    });
    rtk_policy::validate_narrowing(&held, &next).map_err(|_| Outcome::CasConflict)?;
    Ok(next)
}

/// Refuse a version that cannot start this principal's consent anew: another principal's, one that
/// was made from an earlier one, or one that no agent may have, whenever it was journaled `at`.
pub(crate) fn starts_anew(ctx: &Ctx<'_>, next: &ConsentManifest, at: Timestamp) -> Result<()> {
    if next.principal != ctx.principal()? || next.base_version.is_some() {
        return Err(Outcome::CasConflict.into());
    }
    bounded(ctx, next, at)
}

/// The denials this device added on its own authority, or heard of from another one of its
/// principal, and that no controller has seen since.
const DENIED_HERE: &[u8] = b"consent-denied-here";
/// Marks a statement that was first submitted here, and so was made from the version in force here.
const SUBMITTED_HERE: &str = "consent-submitted-here";

pub(crate) fn denials(ctx: &Ctx<'_>) -> Result<Vec<ConsentRule>> {
    Ok(ctx
        .tx
        .get(kind::SINGLETON, DENIED_HERE)?
        .unwrap_or_default())
}

/// Remember the denials that a narrowing or a restored backup adds here to `old`, and return those
/// that are new.
pub(crate) fn denied_here(
    ctx: &Ctx<'_>,
    old: Option<&ConsentManifest>,
    new: &ConsentManifest,
) -> Result<Vec<ConsentRule>> {
    let mut denials = denials(ctx)?;
    let known = denials.len();
    for rule in &new.rules {
        if rule.decision() == ConsentDecision::Deny
            && !old.is_some_and(|old| old.rules.contains(rule))
            && !denials.contains(rule)
        {
            denials.push(rule.clone());
        }
    }
    ctx.tx.put(kind::SINGLETON, DENIED_HERE, &denials)?;
    Ok(denials.split_off(known))
}

pub(crate) fn submitted_here(
    ctx: &mut Ctx<'_>,
    digest: [u8; 32],
    body: &ControllerStatementBody,
) -> Result<()> {
    ctx.tx.put(SUBMITTED_HERE, &digest, &())?;
    crate::blocks::lifts(ctx, digest, body)
}

/// Refuse what `standing` says from now on, and no longer what `lifted` says where this device
/// refused it of its own accord: a controller that wrote the same rule since decides about it. The
/// decision in force stays the one it was, so that what a controller signed against it still applies.
pub(crate) fn take_blocks(
    ctx: &Ctx<'_>,
    standing: &[ConsentRule],
    lifted: &[ConsentRule],
    signed: Option<&ConsentManifest>,
) -> Result<()> {
    let mut denials = denials(ctx)?;
    let mut manifest = crate::ops::consent_config(ctx.tx)?.0;
    let in_force = |rule: &ConsentRule| {
        let rules = manifest.as_ref().map(|held| &held.rules);
        rules.is_some_and(|rules| rules.contains(rule))
    };
    let mut added: Vec<_> = standing.to_vec();
    added.retain(|rule| !denials.contains(rule) || !in_force(rule));
    let mut ended: Vec<_> = lifted.to_vec();
    ended.retain(|rule| denials.contains(rule));
    if added.is_empty() && ended.is_empty() {
        return Ok(());
    }
    denials.retain(|rule| !ended.contains(rule) && !added.contains(rule));
    denials.extend(added.iter().cloned());
    ctx.tx.put(kind::SINGLETON, DENIED_HERE, &denials)?;

    if manifest.is_none()
        && let Some(reference) = reference(ctx)?
    {
        issue(ctx, None, &reference)?;
        manifest = Some(reference);
    }
    let held = manifest.clone().unwrap_or(ConsentManifest {
        principal: ctx.principal()?,
        version: 0,
        base_version: None,
        rules: Vec::new(),
        issued_at: ctx.now,
    });
    let mut next = held.clone();
    // The lift retires the device's decision even if a later controller
    // decision independently requires exactly the same refusal.
    next.rules
        .retain(|rule| !ended.contains(rule) || signed.is_some_and(|m| m.rules.contains(rule)));
    added.retain(|rule| !next.rules.contains(rule));
    next.rules.extend(added);
    if next.rules == held.rules {
        return Ok(());
    }
    next.base_version = Some(held.version);
    next.version = held.version.saturating_add(1);
    next.issued_at = ctx.now;
    crate::identity_bindings::retain_manifest(ctx, &held)?;
    crate::consent::changing(ctx)?;
    keep_decision(ctx, manifest.as_ref(), &next)?;
    ctx.tx.put(kind::SINGLETON, b"consent-manifest", &next)
}

pub(crate) fn install_edit(
    ctx: &Ctx<'_>,
    held: &ConsentManifest,
    next: &ConsentManifest,
) -> Result<()> {
    crate::identity_bindings::retain_manifest(ctx, held)?;
    crate::consent::changing(ctx)?;
    keep_decision(ctx, Some(held), next)?;
    ctx.tx.put(kind::SINGLETON, b"consent-manifest", next)
}

/// Let `next`, which only refuses more than `held`, leave the decision in force the one it was.
fn keep_decision(
    ctx: &Ctx<'_>,
    held: Option<&ConsentManifest>,
    next: &ConsentManifest,
) -> Result<()> {
    let decision = match held {
        Some(held) => Decision {
            version: next.version,
            ..decision(ctx, held)?
        },
        // Nobody has decided anything but the blocks, as with the reference manifest.
        None => Decision {
            version: next.version,
            since: next.version,
            reference: true,
        },
    };
    ctx.tx.put(kind::SINGLETON, DECISION, &decision)
}

/// This device is about to put `next` in force, which refuses more. Where a statement in effect cannot
/// be read here yet, it was made from the version before, and has to apply once it can be read.
pub(crate) fn narrows(ctx: &Ctx<'_>, next: &ConsentManifest) -> Result<()> {
    let state = crate::receive::verdict(crate::identity_journal::settle(ctx))?;
    if let Ok(state) = state
        && crate::identity_journal::unread(ctx, &state)?
    {
        let held = crate::ops::consent_config(ctx.tx)?.0;
        keep_decision(ctx, held.as_ref(), next)?;
    }
    Ok(())
}

/// `next`, which `statement` puts in force, with the denials this device added that its controller
/// cannot have seen. Devices count their versions on their own, so a replacement made from another
/// device's version 2 names a version 2 here that may be this device's block, and only a controller
/// that saw a denial removes it (§12.9).
pub(crate) fn keep_denials(
    ctx: &Ctx<'_>,
    statement: &SignedControllerStatement,
    mut next: ConsentManifest,
) -> Result<ConsentManifest> {
    let mut denials = denials(ctx)?;
    if ctx.tx.exists(SUBMITTED_HERE, &statement.digest()?)? {
        // Do not add a block just to remove it again in a second
        // version. Peers can receive the next statement before the lift.
        let lifted = crate::blocks::lifted_by(ctx, statement.digest()?)?;
        denials.retain(|rule| next.rules.contains(rule) || !lifted.contains(rule));
        ctx.tx.put(kind::SINGLETON, DENIED_HERE, &denials)?;
    }
    for rule in denials {
        if !next.rules.contains(&rule) {
            next.rules.push(rule);
        }
    }
    Ok(next)
}

pub(crate) fn answers_withdrawal(rule: &ConsentRule, space: Option<rtk_types::SpaceId>) -> bool {
    use rtk_proto::ConsentScope::{Space, Thread};
    rule.decision() == ConsentDecision::Deny
        && rule.action() == rtk_proto::ConsentAction::Derivatives
        && *rule.subject() == rtk_proto::ConsentSubject::ViaBridge
        && space.is_none_or(|id| matches!(rule.scope(), Space(s) | Thread(s, _) if s == id))
}

/// Take the withdrawals that `opt_in` answers out of `rules`: those of the same bridge, no wider
/// than the opt-in. Whoever opts in again on this device has changed their mind; one that this
/// device added and the signer elsewhere may not know of stays.
pub(crate) fn lift_withdrawals(
    ctx: &Ctx<'_>,
    statement: &SignedControllerStatement,
    opt_in: &ConsentRule,
    rules: &mut Vec<ConsentRule>,
) -> Result<()> {
    let space = match opt_in.scope() {
        rtk_proto::ConsentScope::Global => None,
        rtk_proto::ConsentScope::Space(id) => Some(id),
        _ => return Err(Outcome::PolicyDenied.into()),
    };
    let answered =
        |rule: &ConsentRule| rule.bridge() == opt_in.bridge() && answers_withdrawal(rule, space);
    let mut denials = denials(ctx)?;
    if ctx.tx.exists(SUBMITTED_HERE, &statement.digest()?)? {
        let lifted = crate::blocks::lifted_by(ctx, statement.digest()?)?;
        denials.retain(|rule| !answered(rule) || !lifted.contains(rule));
        ctx.tx.put(kind::SINGLETON, DENIED_HERE, &denials)?;
    }
    rules.retain(|rule| !answered(rule) || denials.contains(rule));
    Ok(())
}

/// Whether a loosening or replacement waits out its objection window.
fn awaited(ctx: &Ctx<'_>) -> Result<bool> {
    Ok(crate::identity_journal::settle(ctx)?
        .pending()
        .any(|record| {
            let body = &record.statement.statement.body;
            // One that cannot be read here may be a replacement.
            matches!(body.opened(), ControllerStatementBody::ConsentSealed(_))
                || body.next_manifest().is_some()
        }))
}

/// Forget the review of a version that is no longer in force because the key that signed it was
/// compromised: nothing it allowed is issued again until a controller reviews anew.
pub(crate) fn forget(ctx: &Ctx<'_>) -> Result<()> {
    ctx.tx.delete(kind::SINGLETON, REVIEW)
}

/// Record that a controller signed `manifest` at `at`.
pub(crate) fn reviewed(ctx: &Ctx<'_>, manifest: &ConsentManifest, at: Timestamp) -> Result<()> {
    let issued = manifest
        .rules
        .iter()
        .filter(|rule| renewable(rule))
        .cloned()
        .collect();
    let review = ConsentReview {
        reviewed_at: at,
        issued,
    };
    ctx.tx.put(kind::SINGLETON, REVIEW, &review)
}

fn review(ctx: &Ctx<'_>) -> Result<Option<ConsentReview>> {
    ctx.tx.get(kind::SINGLETON, REVIEW)
}

/// Whether a live, reviewed rule explicitly accepts this direct introduction.
pub(crate) fn controller_allows(
    ctx: &Ctx<'_>,
    action: rtk_proto::ConsentAction,
    world: &rtk_policy::ConsentWorld,
) -> Result<bool> {
    let mut rules = crate::consent::for_decision(ctx)?;
    let Some(manifest) = &mut rules.manifest else {
        return Ok(false);
    };
    let Some(review) = review(ctx)? else {
        return Ok(false);
    };
    manifest.rules.retain(|rule| {
        rule.decision() != ConsentDecision::Allow
            || matches!(
                rule.subject(),
                rtk_proto::ConsentSubject::DirectIntroduction { .. }
            ) && review.issued.contains(rule)
    });
    Ok(rules.evaluate(ctx, action, world, false)?.is_allow())
}

/// The next version of `held` with every reviewed allowance that ends soon issued again, or
/// `None` when none does or the review is no longer current.
fn renewal(
    held: &ConsentManifest,
    review: &ConsentReview,
    now: Timestamp,
) -> Result<Option<ConsentManifest>> {
    if now > review.due() {
        return Ok(None);
    }
    let soon = now.saturating_add(RENEW_AHEAD);
    let mut next = held.clone();
    let mut renewed = false;
    for rule in &mut next.rules {
        if review.issued.contains(rule) && rule.expiry().is_some_and(|expiry| expiry <= soon) {
            *rule = rtk_policy::renew_allow_rule(rule, now, review.reviewed_at)?;
            renewed = true;
        }
    }
    next.base_version = Some(held.version);
    next.version = held.version.saturating_add(1);
    next.issued_at = now;
    Ok(renewed.then_some(next))
}

/// Whether `new` is `old` with only the reviewed allowances' expiries moved.
fn reissues(review: &ConsentReview, old: &ConsentManifest, new: &ConsentManifest) -> bool {
    old.rules.len() == new.rules.len()
        && old.rules.iter().zip(&new.rules).all(|(old, new)| {
            old == new
                || review.issued.contains(old)
                    && new.expiry() >= old.expiry()
                    && at(old, new.expiry()).as_ref() == Some(new)
        })
}

impl Endpoint {
    /// The denials of this device that `statement` lifts, when it was first submitted here.
    pub async fn denials_lifted(
        &self,
        statement: &SignedControllerStatement,
    ) -> Result<Vec<ConsentRule>> {
        let Some(next) = statement.statement.body.next_manifest().cloned() else {
            return Ok(Vec::new());
        };
        self.run(move |ctx| {
            let mut lifted = Vec::new();
            for rule in denials(ctx)? {
                if !next.rules.contains(&rule) && crate::blocks::seen(ctx, &next, &rule)? {
                    lifted.push(rule);
                }
            }
            Ok(lifted)
        })
        .await
    }

    /// Whether `statement` was first submitted at this endpoint.
    pub async fn first_submitted_here(
        &self,
        statement: &SignedControllerStatement,
    ) -> Result<bool> {
        let digest = statement.digest()?;
        self.run(move |ctx| ctx.tx.exists(SUBMITTED_HERE, &digest))
            .await
    }

    /// Set the lists F3 leaves to the agent's operator, replacing the ones in force. They come
    /// from the operator's configuration, never from a request an agent can make.
    pub async fn set_agent_policy(&self, policy: AgentConsentPolicy) -> Result<()> {
        self.run_changed(move |ctx| {
            crate::consent::changing(ctx)?;
            ctx.tx
                .put(kind::SINGLETON, crate::ops::AGENT_POLICY, &policy)
        })
        .await
    }

    /// The operator's lists in force.
    pub async fn agent_policy(&self) -> Result<Option<AgentConsentPolicy>> {
        self.run(|ctx| Ok(crate::ops::consent_config(ctx.tx)?.1))
            .await
    }

    /// The controller-signed consent version in force and when it was reviewed.
    pub async fn consent_review(&self) -> Result<Option<ConsentReview>> {
        self.run(|ctx| review(ctx)).await
    }

    /// When the allowances of the manifest in force end for want of a person's review, once that
    /// is near: from [`REVIEW_NOTICE`] before the review stops being current, or before the
    /// allowances end that no controller signed.
    pub async fn consent_review_needed(&self) -> Result<Option<Timestamp>> {
        self.run(|ctx| {
            let (Some(manifest), _) = crate::ops::consent_config(ctx.tx)? else {
                return Ok(None);
            };
            let first = |rules: &[ConsentRule]| {
                rules
                    .iter()
                    .filter(|rule| rule.decision() == ConsentDecision::Allow)
                    .filter_map(ConsentRule::expiry)
                    .min()
            };
            let (ends, notice) = match review(ctx)? {
                Some(review) => {
                    let due = review.due();
                    (first(&review.issued).map(|ends| ends.max(due)), Some(due))
                }
                None => {
                    let ends = first(&manifest.rules);
                    (ends, ends)
                }
            };
            Ok(ends
                .filter(|_| notice.is_some_and(|at| at <= ctx.now.saturating_add(REVIEW_NOTICE))))
        })
        .await
    }

    /// Start from the reference manifest this release ships for the principal's own org (F3),
    /// when no manifest is in force. Nobody but the release wrote it, so it needs no signature,
    /// and for the same reason it accepts no introduction by itself.
    pub async fn install_reference_consent(&self) -> Result<()> {
        self.run_changed(|ctx| {
            if crate::ops::consent_config(ctx.tx)?.0.is_some() {
                return Ok(());
            }
            match initial(ctx)? {
                Some(manifest) => issue(ctx, None, &manifest),
                None => Ok(()),
            }
        })
        .await
    }

    /// Ask the org to reissue expiring allowances even when no controller lives here.
    /// An unsigned reference can receive its first review this way (§25 F3).
    pub async fn org_renewal_due(
        &self,
    ) -> Result<Option<rtk_proto::Signed<rtk_proto::ConsentRenewal>>> {
        self.run(|ctx| {
            if !is_agent(ctx)? || awaited(ctx)? {
                return Ok(None);
            }
            let Some(held) = crate::ops::consent_config(ctx.tx)?.0 else {
                return Ok(None);
            };
            let soon = ctx.now.saturating_add(RENEW_AHEAD);
            if !held
                .rules
                .iter()
                .any(|rule| renewable(rule) && rule.expiry().is_some_and(|at| at <= soon))
            {
                return Ok(None);
            }
            Ok(Some(rtk_proto::Signed::sign(
                rtk_proto::ConsentRenewal {
                    principal: ctx.principal()?,
                    device: ctx.inner.device,
                    base_version: held.version,
                    at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?))
        })
        .await
    }

    /// Validate the approval authority receipt and the current controllers' use threshold
    /// against exactly what is still in force, including any intervening narrowing.
    pub async fn accept_org_reissue(
        &self,
        receipt: rtk_proto::Signed<rtk_proto::ConsentReissue>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let identity = ctx.identity()?;
            let issued = receipt.verify(&identity.authority.key)?;
            let request = &issued.request;
            if request.device != ctx.inner.device
                || request.at > ctx.now
                || ctx.now >= identity.authority.expiry
                || ctx.now.saturating_since(issued.reviewed_at) > REVIEW_CURRENT
                || awaited(ctx)?
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            let held = crate::ops::consent_config(ctx.tx)?
                .0
                .ok_or(Outcome::PolicyDenied)?;
            if held.version != request.base_version {
                return Err(Outcome::CasConflict.into());
            }
            let statement = SignedControllerStatement {
                statement: rtk_policy::org_reissue(
                    &held,
                    request.base_version,
                    request.at,
                    issued.reviewed_at,
                )?,
                signatures: issued.signatures.clone(),
            };
            let next = signed_version(ctx, &statement)?;
            follows(&held, next)?;
            crate::identity_bindings::retain_manifest(ctx, &held)?;
            reviewed(ctx, next, issued.reviewed_at)?;
            issue(ctx, Some(&held), next)?;
            crate::blocks::reissued(ctx, &statement)
        })
        .await
    }

    /// The manifest version a controller this installation holds should sign now: the reference
    /// manifest when none is in force, or the one in force with its reviewed allowances issued
    /// again. `None` when nothing is due.
    pub async fn consent_to_issue(&self) -> Result<Option<ConsentManifest>> {
        self.run(|ctx| {
            let Some(reference) = initial(ctx)? else {
                return Ok(None);
            };
            let due = || match (crate::ops::consent_config(ctx.tx)?.0, review(ctx)?) {
                (None, _) => Ok(Some(reference.clone())),
                (Some(held), Some(review)) => renewal(&held, &review, ctx.now),
                (Some(_), None) => Ok(None),
            };
            // A renewal waits for what a controller already signed. Looking whether that is
            // pending also applies what has matured, so the renewal is worked out again.
            match due()? {
                Some(next) if next.base_version.is_some() => {
                    if awaited(ctx)? {
                        Ok(None)
                    } else {
                        due()
                    }
                }
                due => Ok(due),
            }
        })
        .await
    }

    /// What the person who operates this agent reviews: the version in force, with every
    /// allowance as it stands, or the reference manifest when none is in force.
    pub async fn consent_under_review(&self) -> Result<ConsentUnderReview> {
        self.run(|ctx| {
            let (held, policy) = crate::ops::consent_config(ctx.tx)?;
            let reference = reference(ctx)?.ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
            let manifest = held.unwrap_or_else(|| reference.clone());
            let loosenings = rtk_policy::loosenings(&reference, &manifest)
                .into_iter()
                .filter(|rule| {
                    // An allowance of the reference that was issued at another time is no more
                    // than the reference: only its dates differ.
                    !reference
                        .rules
                        .iter()
                        .any(|own| at(own, None) == at(rule, None))
                })
                .cloned()
                .collect();
            Ok(ConsentUnderReview {
                manifest,
                loosenings,
                policy,
                review: review(ctx)?,
            })
        })
        .await
    }

    /// The version a controller signs to approve `reviewed` again: nothing but the ends of its
    /// allowances and its number changes.
    pub async fn consent_approved_again(
        &self,
        reviewed: ConsentManifest,
    ) -> Result<ConsentManifest> {
        self.run(move |ctx| {
            let held = crate::ops::consent_config(ctx.tx)?.0;
            if held.as_ref().is_some_and(|held| *held != reviewed) {
                return Err(Outcome::CasConflict.into());
            }
            let expiry = ctx.now.saturating_add(ALLOWANCE);
            let mut next = reviewed;
            for rule in &mut next.rules {
                if renewable(rule) {
                    *rule = at(rule, Some(expiry)).ok_or(SdkError::Outcome(Outcome::Malformed))?;
                }
            }
            next.issued_at = ctx.now;
            if held.is_some() {
                next.base_version = Some(next.version);
                next.version = next.version.saturating_add(1);
            }
            Ok(next)
        })
        .await
    }

    /// Take the version a controller signed after reviewing the one in force, and issue its
    /// allowances again for another 90 days. A version that changes anything else is refused.
    pub async fn approve_consent_again(&self, statement: SignedControllerStatement) -> Result<()> {
        self.run_changed(move |ctx| {
            let next = signed_version(ctx, &statement)?;
            let held = crate::ops::consent_config(ctx.tx)?.0;
            if let Some(held) = &held {
                follows(held, next)?;
                if !restates(held, next) {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::identity_bindings::retain_manifest(ctx, held)?;
            }
            reviewed(ctx, next, statement.statement.signed_at.min(ctx.now))?;
            issue(ctx, held.as_ref(), next)?;
            crate::blocks::reissued(ctx, &statement)
        })
        .await?;
        // What waited for this decision is decided by it.
        self.reconsider_airlock().await;
        Ok(())
    }

    /// Take a controller-signed manifest that needs no objection window (F1): the first one, or
    /// the one in force with nothing but its reviewed allowances' expiries moved. Any other
    /// version is a high-risk statement and goes through the principal's journal.
    pub async fn issue_consent(&self, statement: SignedControllerStatement) -> Result<()> {
        self.run_changed(move |ctx| {
            let next = signed_version(ctx, &statement)?;
            let held = crate::ops::consent_config(ctx.tx)?.0;
            match &held {
                None => {
                    if next.version != 1 || next.base_version.is_some() {
                        return Err(Outcome::CasConflict.into());
                    }
                    reviewed(ctx, next, statement.statement.signed_at.min(ctx.now))?;
                }
                Some(held) => {
                    follows(held, next)?;
                    let version = review(ctx)?.ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                    if ctx.now > version.due() || !reissues(&version, held, next) {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    crate::identity_bindings::retain_manifest(ctx, held)?;
                    // A rule narrowed since the review stays out of what is issued again.
                    let issued = held
                        .rules
                        .iter()
                        .zip(&next.rules)
                        .filter(|(old, _)| version.issued.contains(old))
                        .map(|(_, new)| new.clone())
                        .collect();
                    let version = ConsentReview { issued, ..version };
                    ctx.tx.put(kind::SINGLETON, REVIEW, &version)?;
                }
            }
            issue(ctx, held.as_ref(), next)?;
            crate::blocks::reissued(ctx, &statement)
        })
        .await
    }
}

/// An operator can propose a standing opt-in only at enrollment. It remains visible
/// as a loosening against the release reference and needs a controller signature.
fn initial(ctx: &Ctx<'_>) -> Result<Option<ConsentManifest>> {
    let Some(mut manifest) = reference(ctx)? else {
        return Ok(None);
    };
    if crate::ops::consent_config(ctx.tx)?
        .1
        .is_some_and(|policy| policy.initial_direct_introductions)
    {
        manifest.rules.push(ConsentRule::new(
            rtk_proto::ConsentSubject::DirectIntroduction {
                org: ctx.identity()?.credential.statement.org,
                principal: None,
            },
            rtk_proto::ConsentAction::Contact,
            ConsentDecision::Allow,
            None,
            rtk_proto::ConsentScope::Global,
            Some(ctx.now.saturating_add(ALLOWANCE)),
            false,
            None,
            None,
        )?);
    }
    Ok(Some(manifest))
}

/// The release's reference manifest for this principal (F3), if it has one.
///
/// Only an agent has one, because an operator's lists stand behind it. A person is asked about
/// each contact and admission, and a service declines contact and asks about admission (§12.9),
/// so nothing here issues, renews or approves a version for them.
fn reference(ctx: &Ctx<'_>) -> Result<Option<ConsentManifest>> {
    if !is_agent(ctx)? {
        return Ok(None);
    }
    let identity = ctx.identity()?;
    let credential = &identity.credential.statement;
    Ok(Some(rtk_policy::reference_agent_manifest(
        ctx.now,
        ctx.principal()?,
        &AgentConsentPolicy {
            own_org: Some(credential.org),
            ..Default::default()
        },
    )?))
}
