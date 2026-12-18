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
    pub rule: rtk_proto::ConsentRule,
    /// Non-principal audiences may grow as the world changes without a manifest edit.
    pub grows_with_membership: bool,
    /// Age starts at the earliest consecutive manifest version containing this exact rule.
    pub older_than_30_days: bool,
}

/// Owner-authorized `consent ls`; unlike preflight, this accepts the private manifest.
/// The caller supplies authenticated, consecutive prior versions for this principal, oldest
/// first, reaching back through each live allowance's introduction or last change. Re-signing
/// a manifest or narrowing another rule does not renew an unchanged allowance.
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
        .filter(|rule| {
            rule.decision() == rtk_proto::ConsentDecision::Allow
                && rule.expiry().is_some_and(|expiry| now <= expiry)
        })
        .map(|rule| {
            let since = history
                .iter()
                .rev()
                .take_while(|previous| previous.rules.contains(rule))
                .last()
                .map_or(manifest.issued_at, |previous| previous.issued_at);
            StandingAllowance {
                rule: rule.clone(),
                grows_with_membership: !matches!(
                    rule.subject(),
                    rtk_proto::ConsentSubject::Principal(_)
                ),
                older_than_30_days: now.saturating_since(since)
                    > rtk_types::DurationMs::from_days(30),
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
