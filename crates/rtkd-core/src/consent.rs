//! The consent an installation's agents start with and keep (PRD §12.9, §25 F3).
//!
//! `rtk up` and enrollment put the reference manifest in force for the agent's own org, and the
//! operator's lists come from the `[consent]` section of the daemon configuration. Where this
//! installation holds the agent's controller key it signs that first version, and issues its
//! allowances again while the review is current. That is a one-person org reviewing its own
//! version, and on such a host (CC-3) nothing keeps an agent of the same account from the key:
//! what the CLI shows says both. An agent whose controllers are elsewhere starts from the same
//! rules unsigned, and its org signs whatever comes after.

use crate::endpoint::EndpointRuntime;
use crate::ops::domain;
use crate::{Error, Result, config::ConsentConfig};
use rtk_proto::{
    ConsentManifest, ControllerStatement, ControllerStatementBody, PrincipalKind,
    SignedControllerStatement,
};
use rtk_sdk::ConsentUnderReview;
use rtk_types::{DurationMs, Outcome, Timestamp};

/// Put `config` and the consent manifest that is due in force at `runtime`. A principal other
/// than an agent decides each request itself, by the defaults of §12.9.
pub async fn apply(runtime: &EndpointRuntime, config: &ConsentConfig) -> Result<()> {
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
    renew(runtime).await
}

/// Issue the manifest version that is due, if any.
pub async fn renew(runtime: &EndpointRuntime) -> Result<()> {
    let endpoint = runtime.endpoint();
    let Some(manifest) = endpoint.consent_to_issue().await.map_err(domain)? else {
        return Ok(());
    };
    match sign(runtime, manifest).await? {
        Some(statement) => endpoint.issue_consent(statement).await,
        None => endpoint.install_reference_consent().await,
    }
    .map_err(domain)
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

/// `rtk consent review`: what is in force for this agent and what its operator still has to
/// decide, with the code that approves exactly this for another 90 days. With that code it is
/// approved, also after everything has lapsed. It is made in a shell of this machine with a key
/// this machine holds (CC-3), and says so.
pub(crate) async fn review(
    runtime: &EndpointRuntime,
    code: Option<&str>,
) -> Result<Option<String>> {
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
        return Ok(Some(render(&shown, endpoint.now(), &expected)));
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
