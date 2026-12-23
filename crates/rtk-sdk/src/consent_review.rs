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

/// Record that a controller signed `manifest` at `at`.
pub(crate) fn reviewed(ctx: &Ctx<'_>, manifest: &ConsentManifest, at: Timestamp) -> Result<()> {
    let issued = manifest
        .rules
        .iter()
        .filter(|rule| rule.decision() == ConsentDecision::Allow && rule.bridge().is_none())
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

/// Whether a live rule this principal's controller signed allows `action` in `world`. An
/// allowance from anywhere else, such as the unsigned reference manifest, does not count.
pub(crate) fn controller_allows(
    ctx: &Ctx<'_>,
    action: rtk_proto::ConsentAction,
    world: &rtk_policy::ConsentWorld,
) -> Result<bool> {
    let (Some(mut manifest), policy) = crate::ops::consent_config(ctx.tx)? else {
        return Ok(false);
    };
    let Some(review) = review(ctx)? else {
        return Ok(false);
    };
    manifest
        .rules
        .retain(|rule| rule.decision() != ConsentDecision::Allow || review.issued.contains(rule));
    let kind = ctx.identity()?.credential.statement.kind;
    Ok(rtk_policy::evaluate_private_consent(
        ctx.now,
        Some(&manifest),
        action,
        world,
        kind,
        policy.as_ref(),
    )
    .is_allow())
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
                    && ConsentRule::new(
                        old.subject().clone(),
                        old.action(),
                        old.decision(),
                        old.ceiling(),
                        old.scope(),
                        new.expiry(),
                        old.reveal(),
                        old.bridge().cloned(),
                        old.derivative().cloned(),
                    )
                    .is_ok_and(|same| same == *new)
        })
}

impl Endpoint {
    /// Set the lists F3 leaves to the agent's operator, replacing the ones in force. They come
    /// from the operator's configuration, never from a request an agent can make.
    pub async fn set_agent_policy(&self, policy: AgentConsentPolicy) -> Result<()> {
        self.run_changed(move |ctx| {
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
            let manifest = reference(ctx)?;
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", &manifest)
        })
        .await
    }

    /// The manifest version a controller this installation holds should sign now: the reference
    /// manifest when none is in force, or the one in force with its reviewed allowances issued
    /// again. `None` when nothing is due.
    pub async fn consent_to_issue(&self) -> Result<Option<ConsentManifest>> {
        self.run(
            |ctx| match (crate::ops::consent_config(ctx.tx)?.0, review(ctx)?) {
                (None, _) => reference(ctx).map(Some),
                (Some(held), Some(review)) => renewal(&held, &review, ctx.now),
                (Some(_), None) => Ok(None),
            },
        )
        .await
    }

    /// Take a controller-signed manifest that needs no objection window (F1): the first one, or
    /// the one in force with nothing but its reviewed allowances' expiries moved. Any other
    /// version is a high-risk statement and goes through the principal's journal.
    pub async fn issue_consent(&self, statement: SignedControllerStatement) -> Result<()> {
        self.run_changed(move |ctx| {
            let ControllerStatementBody::ConsentReplace(next) = &statement.statement.body else {
                return Err(Outcome::PolicyDenied.into());
            };
            let principal = ctx.principal()?;
            if statement.statement.principal != principal || next.principal != principal {
                return Err(SdkError::Outcome(Outcome::NotAdmitted));
            }
            crate::governance::require_use_threshold(ctx, &statement)?;
            let bound = ctx.now.saturating_add(ALLOWANCE);
            if next.rules.iter().any(|rule| {
                rule.decision() == ConsentDecision::Allow
                    && rule.expiry().is_none_or(|expiry| expiry > bound)
            }) {
                return Err(Outcome::PolicyDenied.into());
            }
            match crate::ops::consent_config(ctx.tx)?.0 {
                None => {
                    if next.version != 1 || next.base_version.is_some() {
                        return Err(Outcome::CasConflict.into());
                    }
                    reviewed(ctx, next, statement.statement.signed_at.min(ctx.now))?;
                }
                Some(held) => {
                    if next.base_version != Some(held.version)
                        || next.version != held.version.saturating_add(1)
                    {
                        return Err(Outcome::CasConflict.into());
                    }
                    let version = review(ctx)?.ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                    if ctx.now > version.due() || !reissues(&version, &held, next) {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    crate::identity_bindings::retain_manifest(ctx, &held)?;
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
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", next)
        })
        .await
    }
}

fn reference(ctx: &Ctx<'_>) -> Result<ConsentManifest> {
    let identity = ctx.identity()?;
    Ok(rtk_policy::reference_agent_manifest(
        ctx.now,
        ctx.principal()?,
        &AgentConsentPolicy {
            own_org: Some(identity.credential.statement.org),
            ..Default::default()
        },
    )?)
}
