//! Publication and denial redaction shared by explain and preflight (§12.9).
use rtk_policy::{AgentConsentPolicy, ConsentResult, ConsentWorld, PublishedConsent, RuleRef};
use rtk_proto::{ConsentAction, ConsentManifest, PrincipalKind};
use rtk_types::{Outcome, PrincipalId, Timestamp, WakeLevel};
use serde::Serialize;

/// Only the projection that its owner deliberately published. Publication is independent of
/// a rule's `reveal` flag. Data gathering must filter private rules before constructing this.
/// `None` in a snapshot means unpublished; `new(None, None)` means published defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublishedRules {
    manifest: Option<ConsentManifest>,
    agent_policy: Option<AgentConsentPolicy>,
}

impl PublishedRules {
    pub fn new(
        manifest: Option<ConsentManifest>,
        agent_policy: Option<AgentConsentPolicy>,
    ) -> Self {
        Self {
            manifest,
            agent_policy,
        }
    }

    /// The publication-safe view used by `rtk explain consent`.
    pub fn manifest(&self) -> Option<&ConsentManifest> {
        self.manifest.as_ref()
    }
}

/// One live standing allowance in the owner's private manifest (§12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StandingAllowance {
    /// The rule's position in the manifest, which a narrowing names it by.
    pub index: usize,
    pub rule: rtk_proto::ConsentRule,
    /// Non-principal audiences may grow as the world changes without a manifest edit.
    pub grows_with_membership: bool,
    /// The earliest manifest version known to have carried this exact rule without a break.
    pub since: Timestamp,
    /// Whether the allowance is older than 30 days. `None` when the versions supplied do not
    /// reach back to where it began and the part they do cover is younger than that.
    pub older_than_30_days: Option<bool>,
}

/// Owner-authorized `consent ls`; unlike preflight, this accepts the private manifest.
/// The caller supplies authenticated prior versions for this principal, oldest first. Each
/// version names the one it replaced, so a version missing from the history is noticed: an
/// allowance whose introduction lies beyond the gap has an unknown age, never a young one.
/// Re-signing a manifest or narrowing another rule does not renew an unchanged allowance.
/// Lists every unexpired allow, including allowances currently masked by an ask or deny.
/// The current rule vocabulary has only expiry, not time-based widening predicates; expiry
/// cannot enlarge the allowed set (expired denials/ceilings remain ask in the policy evaluator).
/// World-dependent audience growth over time is flagged by `grows_with_membership`.
pub fn list(
    manifest: &ConsentManifest,
    history: &[ConsentManifest],
    now: Timestamp,
) -> Result<Vec<StandingAllowance>, crate::Error> {
    let mut next_version = manifest.version;
    for previous in history.iter().rev() {
        if previous.principal != manifest.principal || previous.version >= next_version {
            return Err(crate::Error(Outcome::Malformed));
        }
        next_version = previous.version;
    }
    Ok(manifest
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| {
            rule.decision() == rtk_proto::ConsentDecision::Allow
                && rule.expiry().is_some_and(|expiry| now <= expiry)
        })
        .map(|(index, rule)| {
            let mut oldest = manifest;
            let mut introduced = false;
            for previous in history.iter().rev() {
                if oldest.base_version != Some(previous.version) {
                    break;
                }
                if !previous.rules.contains(rule) {
                    introduced = true;
                    break;
                }
                oldest = previous;
            }
            introduced |= oldest.base_version.is_none();
            let old = now.saturating_since(oldest.issued_at) > rtk_types::DurationMs::from_days(30);
            StandingAllowance {
                index,
                rule: rule.clone(),
                grows_with_membership: !matches!(
                    rule.subject(),
                    rtk_proto::ConsentSubject::Principal(_)
                ),
                since: oldest.issued_at,
                older_than_30_days: (old || introduced).then_some(old),
            }
        })
        .collect())
}

/// Calls exactly the public policy evaluator, including published defaults and `Unknown`.
pub fn evaluate(
    now: Timestamp,
    published: Option<&PublishedRules>,
    action: ConsentAction,
    world: &ConsentWorld,
    kind: PrincipalKind,
) -> ConsentResult {
    rtk_policy::evaluate_published_consent(
        now,
        published.map(|p| PublishedConsent::new(p.manifest.as_ref())),
        action,
        world,
        kind,
        published.and_then(|p| p.agent_policy.as_ref()),
    )
}

/// The published manifest and its evaluation for `explain consent`, not a denial payload.
/// Use `Denial::from_consent` to discard decision and manifest before reporting a denial.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConsentView {
    /// These obligations hold even when no consent rule is published.
    pub non_waivable: &'static str,
    derivative_enforcement: &'static str,
    principal: PrincipalId,
    action: ConsentAction,
    outcome: Option<Outcome>,
    ceiling: Option<WakeLevel>,
    revealed_rule: Option<RuleRef>,
    decision: Option<rtk_proto::ConsentDecision>,
    published: Option<PublishedRules>,
}

pub(crate) fn published_decision(result: &ConsentResult) -> Option<rtk_proto::ConsentDecision> {
    match result {
        ConsentResult::Allow { .. } => Some(rtk_proto::ConsentDecision::Allow),
        ConsentResult::Ask => Some(rtk_proto::ConsentDecision::Ask),
        ConsentResult::Deny { .. } => Some(rtk_proto::ConsentDecision::Deny),
        ConsentResult::Unknown => None,
    }
}

impl ConsentView {
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn action(&self) -> ConsentAction {
        self.action
    }
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }
    pub fn ceiling(&self) -> Option<WakeLevel> {
        self.ceiling
    }
    pub fn revealed_rule(&self) -> Option<&RuleRef> {
        self.revealed_rule.as_ref()
    }
    /// A published `ask` means the controller ceremony/airlock is needed; an unpublished
    /// manifest has no decision, never an inferred allow or cause of denial.
    pub fn decision(&self) -> Option<rtk_proto::ConsentDecision> {
        self.decision
    }

    pub fn evaluate(
        principal: PrincipalId,
        published: Option<&PublishedRules>,
        now: Timestamp,
        action: ConsentAction,
        world: &ConsentWorld,
        kind: PrincipalKind,
    ) -> Self {
        let result = evaluate(now, published, action, world, kind);
        let outcome = result.sender_outcome(action);
        let decision = published_decision(&result);
        let (ceiling, revealed_rule) = match result {
            ConsentResult::Allow { ceiling } => (ceiling, None),
            ConsentResult::Deny { revealed_rule } => (None, revealed_rule),
            _ => (None, None),
        };
        Self {
            non_waivable: "Consent can only restrict what others may do. It cannot veto andon, cancellation, revocation, removal or safety notices from space:admin. These protect members and stop unsafe work. The audit and envelope duties disclosed before joining are conditions of membership. To leave, use `rtk space leave SPACE`. If already removed, you need not leave again.",
            derivative_enforcement: rtk_policy::DERIVATIVE_ENFORCEMENT,
            principal,
            action,
            outcome,
            ceiling,
            revealed_rule,
            published: published.cloned(),
            decision,
        }
    }
    pub fn published(&self) -> Option<&PublishedRules> {
        self.published.as_ref()
    }
}
