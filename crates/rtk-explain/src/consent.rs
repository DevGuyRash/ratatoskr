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

    /// The publication-safe view used by `rtk consent ls` and `rtk explain consent`.
    pub fn manifest(&self) -> Option<&ConsentManifest> {
        self.manifest.as_ref()
    }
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

/// A denial never includes a cause unless the *published* denying rule opted into reveal.
/// No constructor accepts a private evaluator result or arbitrary denial text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConsentView {
    pub principal: PrincipalId,
    pub action: ConsentAction,
    pub outcome: Option<Outcome>,
    pub ceiling: Option<WakeLevel>,
    pub revealed_rule: Option<RuleRef>,
    published: Option<PublishedRules>,
}

impl ConsentView {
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
        }
    }
    pub fn published(&self) -> Option<&PublishedRules> {
        self.published.as_ref()
    }
}
