//! The consent an installation's agents start with and keep (PRD §12.9, §25 F3).
//!
//! `rtk up` and enrollment put the reference manifest in force for the agent's own org, and the
//! operator's lists come from the `[consent]` section of the daemon configuration. F3 has the
//! org's security owner approve each version in a ceremony, and lets a one-person org review
//! itself. So only the installation that founded the org signs that first version, and says that
//! it is self-reviewed: on such a host (CC-3) nothing keeps an agent of the same account from the
//! key. Everywhere else the reference starts unsigned, introductions wait in the airlock, and the
//! person who controls the agent signs a version with `rtk consent review`. A signed version's
//! allowances are issued again while its review is current.

use crate::endpoint::EndpointRuntime;
use crate::ops::domain;
use crate::{Error, Result, config::ConsentConfig};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentScope, ConsentSubject,
    ControllerStatement, ControllerStatementBody, PrincipalKind, SignedControllerStatement,
};
use rtk_sdk::ConsentUnderReview;
use rtk_types::{DurationMs, Outcome, PrincipalId, Timestamp};

/// Put `config` and the consent manifest that is due in force at `runtime`, an agent of the
/// installation of `founder` (or that endpoint itself). A principal other than an agent decides
/// each request itself, by the defaults of §12.9.
pub async fn apply(
    runtime: &EndpointRuntime,
    founder: &EndpointRuntime,
    config: &ConsentConfig,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let Ok(identity) = endpoint.identity().await else {
        return Ok(());
    };
    let credential = &identity.credential.statement;
    if credential.kind != PrincipalKind::Agent {
        return Ok(());
    }
    let mut policy = config.policy(credential.org);
    policy
        .operation_allow_list
        .extend(runtime.provisioned_operations());
    if endpoint.agent_policy().await.map_err(domain)?.as_ref() != Some(&policy) {
        endpoint.set_agent_policy(policy).await.map_err(domain)?;
    }
    let Some(manifest) = endpoint.consent_to_issue().await.map_err(domain)? else {
        return Ok(());
    };
    let first = manifest.base_version.is_none();
    if first && !crate::identity::founded_org(founder, credential.org).await? {
        return endpoint.install_reference_consent().await.map_err(domain);
    }
    match sign(runtime, manifest).await? {
        Some(statement) => endpoint.issue_consent(statement).await,
        None if first => endpoint.install_reference_consent().await,
        // The controllers moved to another device, which renews with a review of its own.
        None => Ok(()),
    }
    .map_err(domain)
}

/// What `rtk up` says about the consent in force at `runtime` (F3).
pub(crate) async fn standing(runtime: &EndpointRuntime) -> Result<rtk_api::dto::ConsentStanding> {
    use rtk_api::dto::{ConsentReviewState as State, ConsentStanding};
    let endpoint = runtime.endpoint();
    let identity = endpoint.identity().await.map_err(domain)?;
    let review = endpoint.consent_review().await.map_err(domain)?;
    let (state, explanation) = match &review {
        _ if identity.credential.statement.kind != PrincipalKind::Agent => (
            State::AskedEachTime,
            "You are asked about every introduction and invitation: see `rtk airlock list`.",
        ),
        None => (
            State::Unreviewed,
            "Nobody has reviewed what this agent accepts: introductions wait in `rtk airlock list`, and what it accepts now ends within 30 days. The person who controls it reviews that with `rtk consent review`.",
        ),
        Some(review) if review.due() < endpoint.now() => (
            State::Lapsed,
            "The last review is over 90 days old: what this agent accepts ends without renewal. Review it with `rtk consent review`.",
        ),
        Some(_) if !holds_controller(runtime).await? => (
            State::Reviewed,
            "The person who controls this agent signed what it accepts. `rtk consent review` shows it.",
        ),
        Some(_) => (
            State::SelfReviewed,
            "This installation reviewed its own version, with a key on this machine. People and agents of your organization can start conversations with this agent. Any program of your account can use that key, so this protects against others and not against your own agents. `rtk consent review` shows what is in force.",
        ),
    };
    Ok(ConsentStanding {
        state,
        due: review.as_ref().map(rtk_sdk::ConsentReview::due),
        explanation: explanation.into(),
    })
}

async fn holds_controller(runtime: &EndpointRuntime) -> Result<bool> {
    let set = runtime.endpoint().controller_set().await.map_err(domain)?;
    Ok(runtime.controller_for(&set)?.is_some())
}

/// `manifest` signed with the controller key this installation holds, if it holds one.
async fn sign(
    runtime: &EndpointRuntime,
    manifest: ConsentManifest,
) -> Result<Option<SignedControllerStatement>> {
    let endpoint = runtime.endpoint();
    let set = endpoint.controller_set().await.map_err(domain)?;
    let Some(controller) = runtime.controller_for(&set)? else {
        return Ok(None);
    };
    let statement = ControllerStatement {
        principal: manifest.principal,
        signed_at: endpoint.now(),
        body: ControllerStatementBody::ConsentReplace(manifest),
    };
    SignedControllerStatement::sign_ed25519(statement, &[&controller])
        .map(Some)
        .map_err(domain)
}

/// One step a person takes about the consent of a principal of this installation, in a shell.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Step {
    /// Show the version in force, or approve it with the code it was shown with.
    Review { code: Option<String> },
    /// Refuse a principal from now on.
    Block { principal: PrincipalId },
}

/// `rtk consent block`: refuse `other` at once and in everything it could ask of `runtime`
/// (§12.9, `consent:narrow`). Only denials are added, so this needs no controller and no manifest
/// in force: without one, the defaults go on deciding everything else.
pub(crate) async fn block(runtime: &EndpointRuntime, other: PrincipalId) -> Result<()> {
    let endpoint = runtime.endpoint();
    let me = runtime.principal();
    if other == me {
        return Err(Error::malformed("a principal does not block itself"));
    }
    let held = endpoint.consent_manifest(me).await.map_err(domain)?;
    let mut next = held.map_or_else(
        || ConsentManifest {
            principal: me,
            version: 0,
            base_version: None,
            rules: Vec::new(),
            issued_at: endpoint.now(),
        },
        |held| held.statement,
    );
    for action in [
        ConsentAction::Contact,
        ConsentAction::Admission,
        ConsentAction::Dispatch,
        ConsentAction::Secrets,
        ConsentAction::Wake,
        ConsentAction::Mention,
        ConsentAction::ReplyNotification,
    ] {
        let deny = rtk_proto::ConsentRule::new(
            ConsentSubject::Principal(other),
            action,
            ConsentDecision::Deny,
            None,
            ConsentScope::Global,
            None,
            false,
            None,
            None,
        )
        .map_err(domain)?;
        if !next.rules.contains(&deny) {
            next.rules.push(deny);
        }
    }
    next.base_version = Some(next.version);
    next.version = next.version.saturating_add(1);
    next.issued_at = endpoint.now();
    endpoint.narrow_consent(next).await.map_err(domain)?;
    // What it already sent has nothing to wait for any more.
    for item in endpoint.airlock().await.map_err(domain)? {
        if item.inviter == other {
            endpoint
                .decline_invitation(item.space, item.proposal)
                .await
                .map_err(domain)?;
        }
    }
    Ok(())
}

/// `rtk consent review`: what is in force for this agent and what its operator still has to
/// decide, with the code that approves exactly this for another 90 days. With that code it is
/// approved, also after everything has lapsed. It is made in a shell of this machine with a key
/// this machine holds (CC-3), and says so.
pub(crate) async fn review(
    runtime: &EndpointRuntime,
    code: Option<&str>,
) -> Result<Option<(rtk_types::ProposalId, String)>> {
    let endpoint = runtime.endpoint();
    let identity = endpoint.identity().await.map_err(domain)?;
    if identity.credential.statement.kind != PrincipalKind::Agent {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "only an agent has a standing consent to review: you are asked each time",
        ));
    }
    let shown = endpoint.consent_under_review().await.map_err(domain)?;
    let digest = rtk_proto::tagged_digest(
        "ratatoskr.daemon.consent-review",
        &(&shown.manifest, &shown.policy),
    )
    .map_err(domain)?;
    let expected = crate::ceremony::short_code(&digest);
    let Some(code) = code else {
        let text = render(&shown, endpoint.now(), &expected);
        return Ok(Some((rtk_sdk::proposal_id(&digest), text)));
    };
    // The agent whose consent it is holds the same credential there (§17.5).
    if runtime.is_installed() {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            "on a system install the next version is signed on the person's own device: `rtkd device sign` there, then `rtk consent replace`",
        ));
    }
    if !code.trim().eq_ignore_ascii_case(&expected) {
        return Err(Error::denied("the code does not belong to this version"));
    }
    let next = endpoint
        .consent_approved_again(shown.manifest)
        .await
        .map_err(domain)?;
    let statement = sign(runtime, next).await?.ok_or_else(|| {
        Error::refused(
            Outcome::SeparationRequired,
            "this machine holds no controller key of the agent: sign its next version on the device that does",
        )
    })?;
    endpoint
        .approve_consent_again(statement)
        .await
        .map_err(domain)?;
    Ok(None)
}

fn render(shown: &ConsentUnderReview, now: Timestamp, code: &str) -> String {
    use std::fmt::Write;
    let rule = |text: &mut String, rule: &rtk_proto::ConsentRule| {
        let named = rtk_policy::RuleRef::from_rule(rule);
        let end = match rule.expiry() {
            Some(end) if end < now => ", lapsed".to_owned(),
            Some(end) => format!(
                ", {} days left",
                end.saturating_since(now).as_millis() / DurationMs::from_days(1).as_millis()
            ),
            None => String::new(),
        };
        let _ = writeln!(
            text,
            "  {:?} {:?} by {} ({}){end}",
            rule.decision(),
            named.action,
            named.subject,
            named.scope
        );
    };
    let list = |text: &mut String, what: &str, values: Vec<String>| {
        let values = match values.is_empty() {
            true => "none".to_owned(),
            false => values.join(", "),
        };
        let _ = writeln!(text, "  {what}: {values}");
    };
    let mut text = format!(
        "Consent of {}, version {}.\nRules in force:\n",
        shown.manifest.principal, shown.manifest.version
    );
    for held in &shown.manifest.rules {
        rule(&mut text, held);
    }
    text.push_str("Rules that accept more than the release's reference:\n");
    if shown.loosenings.is_empty() {
        text.push_str("  none\n");
    }
    for held in &shown.loosenings {
        rule(&mut text, held);
    }
    if let Some(policy) = &shown.policy {
        text.push_str("Your lists in the [consent] section of daemon.toml:\n");
        list(
            &mut text,
            "may start a conversation or, from another org, ask to",
            policy
                .allowed_org_roles
                .iter()
                .map(|(org, role)| format!("{role} of {org}"))
                .collect(),
        );
        list(
            &mut text,
            "operations executed on request",
            policy.operation_allow_list.iter().cloned().collect(),
        );
        list(
            &mut text,
            "approved destinations",
            policy.approved_destinations.iter().cloned().collect(),
        );
        list(
            &mut text,
            "contained secrets accepted from",
            policy
                .contained_secret_principals
                .iter()
                .map(ToString::to_string)
                .collect(),
        );
    }
    text.push_str(&match &shown.review {
        Some(review) if review.due() >= now => format!(
            "The allowances renew themselves for another {} days.\n",
            review.due().saturating_since(now).as_millis() / DurationMs::from_days(1).as_millis()
        ),
        Some(_) => {
            "The last review is over 90 days old: the allowances no longer renew themselves.\n"
                .to_owned()
        }
        None => "No controller has signed this version: its allowances end without renewal.\n"
            .to_owned(),
    });
    let _ = write!(
        text,
        "Approving keeps these rules for another 90 days. It is your own review of your own version, made on a machine your agents share.\nCode: {code}"
    );
    text
}
