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
use rtk_env::log::{self, note};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentScope, ConsentSubject,
    ControllerStatement, ControllerStatementBody, PrincipalKind, SignedControllerStatement,
};
use rtk_sdk::ConsentUnderReview;
use rtk_types::{Outcome, PrincipalId, Timestamp};

/// The protection and its limits, shown before the controller decides (§12.9).
const CONTROLLER_LIMIT: &str = "An injected or misbehaving agent that does not control a controller key cannot widen its own exposure. A malicious or compromised controller can loosen the manifest. This protection does not cover a sidecar that can reach the controller key (CC-3) or a compromised endpoint that already holds the plaintext.";

const DAY: u64 = 24 * 60 * 60 * 1000;
/// What somebody hears whose widening has its place in the space.
pub(crate) const WIDENED: &str = "widened. It holds for what is sent there from now on and until something narrower is published; what was sent while it was narrower stays as it is";
/// What somebody hears who let a member's mentions pull their agent in.
pub(crate) const PULLED: &str =
    "allowed for 30 days, on this device. `rtk mention pull` with `allow: false` stops it";
const BROKER_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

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
    let path = founder.state_directory().join("approved-destinations.rce");
    if let Some(bytes) = crate::partners::read(&path)? {
        let signed = rtk_codec::from_slice(&bytes).map_err(domain)?;
        endpoint
            .install_org_destinations(signed)
            .await
            .map_err(domain)?;
    }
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
    // What changed since the last round may decide what waits.
    endpoint.reconsider_airlock().await;
    if !crate::identity::founded_org(founder, credential.org).await? {
        endpoint.install_reference_consent().await.map_err(domain)?;
        // A missing review or an unavailable authority never falls back to a local key.
        if runtime.enrollment().is_ok()
            && let Err(error) = crate::roles::enrollment::renew_consent(runtime).await
        {
            note!(
                Warn,
                log::Step::Consent,
                "the organization did not renew this agent's consent",
                principal = runtime.principal(),
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
        return Ok(());
    }
    let Some(manifest) = endpoint.consent_to_issue().await.map_err(domain)? else {
        return Ok(());
    };
    let first = manifest.base_version.is_none();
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
        None if !contact_allowed(runtime).await? => (
            State::Unreviewed,
            "Nobody has reviewed what this agent accepts, and that ended: it declines everybody who introduces themselves. The person who controls it reviews that with `rtk consent review`.",
        ),
        None => (
            State::Unreviewed,
            "Nobody has reviewed what this agent accepts: introductions wait in `rtk airlock list`. Without `rtk consent review`, its initial allowances lapse after 30 days.",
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
            "This installation reviewed its own version, with a key on this machine. Any program of your account can use that key, so this protects against others and not against your own agents. `rtk consent review` shows what is in force.",
        ),
    };
    Ok(ConsentStanding {
        state,
        due: review.as_ref().map(rtk_sdk::ConsentReview::due),
        explanation: format!("{explanation} {CONTROLLER_LIMIT}"),
    })
}

/// Whether a live rule of the manifest in force still allows introductions.
async fn contact_allowed(runtime: &EndpointRuntime) -> Result<bool> {
    let endpoint = runtime.endpoint();
    let held = endpoint.consent_manifest(runtime.principal()).await;
    let now = endpoint.now();
    Ok(held.map_err(domain)?.is_some_and(|held| {
        held.statement.rules.iter().any(|rule| {
            rule.action() == ConsentAction::Contact
                && rule.decision() == ConsentDecision::Allow
                && rule.expiry().is_none_or(|end| end >= now)
        })
    }))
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

/// What the installation's owner asks about the consent of a principal of it, in a shell.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The agent's name; without one, the installation's own principal.
    pub agent: Option<String>,
    pub step: Step,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Step {
    /// Replace the history of consent with a restrictive starting point.
    Reset { code: Option<String> },
    /// Show the version in force, or approve it with the code it was shown with.
    Review { code: Option<String> },
    /// Refuse a principal from now on.
    Block { principal: PrincipalId },
    /// Release one earlier publication's copy limits on a single thread.
    LiftThread {
        space: rtk_types::SpaceId,
        thread: rtk_types::ThreadId,
        code: Option<String>,
    },
    /// Show what widening a published derivative decision means, or do it with the code it was
    /// shown with.
    Widen {
        space: rtk_types::SpaceId,
        value: rtk_proto::DerivativeValue,
        code: Option<String>,
    },
    /// Show what it means that a member's mentions reach the agent in threads it does not follow, or
    /// allow it with the code it was shown with.
    AllowPull {
        space: rtk_types::SpaceId,
        sender: PrincipalId,
        code: Option<String>,
    },
}

/// The signed text follows the same note-to-self routes as local blocks.
pub(crate) async fn unreached(endpoint: &rtk_sdk::Endpoint) -> Option<String> {
    match endpoint.devices_without_blocks().await {
        Ok(devices) if devices.is_empty() => None,
        Ok(devices) => {
            let names = devices.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
            Some(format!("These devices share no note-to-self with this one and will not receive the text of the change: {names}. Give them the signed statement or add them to the note-to-self."))
        }
        Err(_) => Some("Could not check which devices share this note-to-self. Other devices may need the signed statement.".into()),
    }
}

pub(crate) fn unread_notice(ids: &[rtk_types::ProposalId]) -> String {
    let changes = ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "This device cannot read these consent changes already in force: {changes}. Bring another device online in the shared note-to-self or provide the signed text before reviewing the rules. If the text is lost, preview a new list with `rtk consent reset`."
    )
}

/// `rtk consent block`: refuse `other` at once and in everything it could ask of `runtime`, on
/// this device and on the others that share its note-to-self (§12.9, `consent:narrow`). Says where
/// else it holds. Only denials are added, so this needs no controller and no manifest
/// in force: without one, the defaults go on deciding everything else.
pub(crate) async fn block(runtime: &EndpointRuntime, other: PrincipalId) -> Result<&'static str> {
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
    let mut again = Vec::new();
    for action in rtk_sdk::BLOCK_ACTIONS {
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
        if next.rules.contains(&deny) {
            again.push(deny);
        } else {
            next.rules.push(deny);
        }
    }
    next.base_version = Some(next.version);
    next.version = next.version.saturating_add(1);
    next.issued_at = endpoint.now();
    // What it already sent burns with this: it has nothing to wait for any more.
    endpoint.narrow_consent(next).await.map_err(domain)?;
    if !again.is_empty() {
        endpoint.block_again(again).await.map_err(domain)?;
    }
    let left_out = endpoint.devices_without_blocks().await;
    Ok(if left_out.is_ok_and(|devices| devices.is_empty()) {
        "on this device, and on every other one that is in the same note-to-self, now or later, as soon as it is online"
    } else {
        "on this device, and on those that are in the same note-to-self. There is another device that is not in it: bring it in with `rtk invite`, or repeat the block there"
    })
}

/// Reconstruct a narrow starting point even when every earlier opening
/// was lost. An empty list would fall back to default allowances (§12.9).
pub(crate) async fn reset(runtime: &EndpointRuntime, code: Option<&str>) -> Result<Loosening> {
    use ConsentAction::*;
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer().await?;
    endpoint.sync_identity(&client).await.map_err(domain)?;
    let follows = endpoint.last_consent_statement().await.map_err(domain)?;
    let mut rules = endpoint
        .consent_manifest(runtime.principal())
        .await
        .map_err(domain)?
        .map(|held| held.statement.rules)
        .unwrap_or_default();
    rules.retain(|rule| rule.decision() == ConsentDecision::Deny);
    for action in [
        Contact,
        Admission,
        Wake,
        Mention,
        ReplyNotification,
        Dispatch,
        Secrets,
        Derivatives,
        Observation,
        SpacePosture,
    ] {
        // A new blanket denial of contact or admission would also withdraw
        // prior joins. Ask on new requests and preserve explicit denials.
        let decision = match action {
            Contact | Admission => ConsentDecision::Ask,
            _ => ConsentDecision::Deny,
        };
        let rule = rtk_proto::ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            decision,
            None,
            ConsentScope::Global,
            None,
            false,
            None,
            None,
        )
        .map_err(domain)?;
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    let manifest = ConsentManifest {
        principal: runtime.principal(),
        version: 1,
        base_version: None,
        rules,
        issued_at: endpoint.now(),
    };
    let body = ControllerStatementBody::ConsentReset { follows, manifest };
    sign_shown(runtime, body, code).await
}

const LIFTED: &str = "The signed thread release was published. Other restrictions still apply. Run lift-thread again to check for another publication.";

pub(crate) async fn lift_thread(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
    code: Option<&str>,
) -> Result<(Option<(rtk_types::ProposalId, String)>, &'static str)> {
    let body = runtime
        .endpoint()
        .thread_release(space, thread)
        .await
        .map_err(domain)?;
    match sign_shown(runtime, body, code).await? {
        Loosening::Shown(id, text) => Ok((Some((id, text)), LIFTED)),
        Loosening::Signed(decision) => Ok((None, loosen(runtime, *decision).await?)),
    }
}

/// `rtk consent widen`: let others do more again with what this principal sends in `space` than it
/// last decided (§12.9 `consent:loosen`). Without the code it shows what that means. With it, the
/// controller keys this machine holds sign exactly that, and it counts from its place in the space.
pub(crate) async fn widen(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
    value: rtk_proto::DerivativeValue,
    code: Option<&str>,
) -> Result<(Option<(rtk_types::ProposalId, String)>, &'static str)> {
    let endpoint = runtime.endpoint();
    let body = match endpoint.derivative_widening(space, value).await {
        Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::NotFound => {
            return Err(Error::refused(
                Outcome::NotFound,
                "nothing narrower is published for this principal in that space: decide with `rtk consent publish-derivatives`",
            ));
        }
        Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::CasConflict => {
            return Err(Error::refused(
                Outcome::CasConflict,
                "an earlier decision made on this device still waits to be sent to that space: try again once it is there",
            ));
        }
        body => body.map_err(domain)?,
    };
    match sign_shown(runtime, body, code).await? {
        Loosening::Shown(id, text) => Ok((Some((id, text)), WIDENED)),
        Loosening::Signed(decision) => Ok((None, loosen(runtime, *decision).await?)),
    }
}

/// `rtk consent allow-pull`: let mentions by `sender` reach this agent in threads of `space` that it
/// does not follow (§6.8). Shown and signed as [`widen`] is.
pub(crate) async fn allow_pull(
    runtime: &EndpointRuntime,
    space: rtk_types::SpaceId,
    sender: PrincipalId,
    code: Option<&str>,
) -> Result<Option<(rtk_types::ProposalId, String)>> {
    let endpoint = runtime.endpoint();
    let identity = endpoint.identity().await.map_err(domain)?;
    if identity.credential.statement.kind == PrincipalKind::Human {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is for an agent, named with `--agent`: you decide about your own mentions with `rtk mention pull`",
        ));
    }
    let body = endpoint.mention_pull_statement(space, sender).await;
    let body = body.map_err(domain)?;
    match sign_shown(runtime, body, code).await? {
        Loosening::Shown(id, text) => return Ok(Some((id, text))),
        Loosening::Signed(decision) => loosen(runtime, *decision).await?,
    };
    Ok(None)
}

/// What a person's step about a loosening came to.
pub(crate) enum Loosening {
    /// What it means, under the ID and with the code or the way to sign it.
    Shown(rtk_types::ProposalId, String),
    /// They repeated it with the code: signed with the controller keys this machine holds.
    Signed(Box<SignedControllerStatement>),
}

/// Separate local instructions from the exact decision being approved.
fn preview(hints: &str, decision: &str, code: Option<&str>) -> String {
    let hints = format!("{CONTROLLER_LIMIT}\n{hints}");
    match code {
        Some(code) => format!(
            "Local hints only (not covered by the code). Verify the IDs independently.\n{hints}\n\nDecision covered by the code:\n{decision}\nCode: {code}"
        ),
        None => format!(
            "Decision to review on the signing device:\n{decision}\n\nLocal signing instructions:\n{hints}"
        ),
    }
}

/// A preview and its confirmation have different signing times. Bind
/// the lifetime from confirmation, never a moving estimate of an end.
async fn sign_shown(
    runtime: &EndpointRuntime,
    body: ControllerStatementBody,
    code: Option<&str>,
) -> Result<Loosening> {
    let endpoint = runtime.endpoint();
    let set = endpoint.controller_set().await.map_err(domain)?;
    let reset = matches!(body, ControllerStatementBody::ConsentReset { .. });
    // Whoever calls an installed service holds the same credential as its agents (§17.5).
    let keys = if runtime.is_installed() {
        Vec::new()
    } else {
        crate::second_device::held_in(runtime, &set)?
    };
    let immediate = rtk_identity::effective_without_window(&set, &body, keys.len());
    let here = immediate
        || (keys.len() == 1
            && (reset
                || matches!(
                    body,
                    ControllerStatementBody::DerivativeLoosen { .. }
                        | ControllerStatementBody::LiftThread { .. }
                )));
    let mut decision = format!("Principal {}.\n", runtime.principal());
    let mut stable = body.clone();
    match &mut stable {
        ControllerStatementBody::MentionPull {
            space,
            sender,
            device,
            base,
            expiry,
        } if here => {
            let days = rtk_sdk::PULL_LIFETIME.as_millis() / DAY;
            *expiry = Timestamp::from_millis(0);
            decision.push_str(&format!("Replace decision {base}. Let mentions by principal {sender} reach device {device} in threads of space {space} that it does not follow for {days} days from confirmation. Other mention and wake rules still apply.\n"));
        }
        ControllerStatementBody::ConsentReset { manifest, .. } => {
            manifest.issued_at = Timestamp::from_millis(0);
            decision.push_str(&rtk_policy::render_statement_body(&body).map_err(domain)?);
        }
        ControllerStatementBody::DerivativeLoosen { .. }
        | ControllerStatementBody::LiftThread { .. }
        | ControllerStatementBody::MentionPull { .. } => {
            decision.push_str(&rtk_policy::render_statement_body(&body).map_err(domain)?);
        }
        _ => return Err(Error::malformed("consent decision")),
    }
    if here && !immediate {
        decision.push_str("One controller key proposes this change. It can take effect only after the objection window (normally 72 hours) if nobody vetoes it.\n");
    }
    let digest = rtk_proto::tagged_digest(
        "ratatoskr.daemon.consent-loosening",
        &(runtime.principal(), &stable, &set, immediate, &decision),
    )
    .map_err(domain)?;
    let expected = crate::ceremony::short_code(&digest);
    let statement = ControllerStatement {
        principal: runtime.principal(),
        body,
        signed_at: endpoint.now(),
    };
    let Some(code) = code else {
        let mut hints = String::new();
        if reset && let Some(warning) = unreached(endpoint).await {
            hints.push_str(&warning);
            hints.push('\n');
        }
        if here {
            hints.push_str("It is signed with keys on this machine. ");
            hints.push_str(crate::ceremony::SHARED_MEANS);
        } else {
            let command = if reset { "replace" } else { "loosen" };
            let body = serde_json::to_string(&statement.body)
                .map_err(|_| Error::malformed("statement"))?;
            hints.push_str(&format!(
                "It is signed on the device that holds the controller keys, and not here. Give `rtkd device sign --state-dir DIRECTORY` there this line:\n{body}\nSave what it prints after your confirmation, bring it here, and run `rtk consent {command} --args @FILE`, with the same `--agent` as now."
            ));
        }
        let text = preview(&hints, &decision, here.then_some(expected.as_str()));
        return Ok(Loosening::Shown(rtk_sdk::proposal_id(&digest), text));
    };
    if !here {
        return Err(Error::refused(
            Outcome::SeparationRequired,
            "this machine does not hold the two controller keys that this needs: the same command without the code says how to sign it where they are",
        ));
    }
    if !code.trim().eq_ignore_ascii_case(&expected) {
        return Err(Error::denied(
            "the code does not belong to this decision, or something else was decided since",
        ));
    }
    let statement = if immediate && !reset {
        statement
    } else {
        ControllerStatement {
            body: statement
                .body
                .sealed(&mut rand_core::OsRng)
                .map_err(domain)?,
            ..statement
        }
    };
    SignedControllerStatement::sign_ed25519(statement, &keys.iter().collect::<Vec<_>>())
        .map(|decision| Loosening::Signed(Box::new(decision)))
        .map_err(domain)
}

/// Whether [`loosen`] handles this decision, including a sealed window proposal.
pub(crate) fn decided_here(body: &ControllerStatementBody) -> bool {
    matches!(
        body.opened(),
        ControllerStatementBody::DerivativeLoosen { .. }
            | ControllerStatementBody::LiftThread { .. }
            | ControllerStatementBody::MentionPull { .. }
    )
}

/// Put in force what the controllers signed, and say what it does. A widening waits until it has its
/// place in the space.
pub(crate) async fn loosen(
    runtime: &EndpointRuntime,
    decision: SignedControllerStatement,
) -> Result<&'static str> {
    let endpoint = runtime.endpoint();
    if let ControllerStatementBody::MentionPull { .. } = &decision.statement.body {
        endpoint
            .accept_mention_pull(decision)
            .await
            .map_err(domain)?;
        return Ok(PULLED);
    }
    let client = runtime.sequencer().await?;
    if matches!(
        decision.statement.body,
        ControllerStatementBody::ConsentSealed(_)
    ) && decision.signatures.len() < 2
    {
        return match endpoint
            .submit_controller_statement(&client, decision)
            .await
            .map_err(domain)?
        {
            rtk_sdk::ControllerWrite::Pending(_) => Ok(
                "proposed. The narrower decision stands during the objection window. A veto or another projection cancels this change",
            ),
            rtk_sdk::ControllerWrite::Applied => Ok("approved for publication in the space"),
            _ => Err(Error::denied("the proposed decision did not take effect")),
        };
    }
    let lift = matches!(
        decision.statement.body.opened(),
        ControllerStatementBody::LiftThread { .. }
    );
    let id = endpoint.widen_derivative_consent(decision).await;
    let id = id.map_err(domain)?;
    client
        .wait_accepted(id, BROKER_WAIT)
        .await
        .map_err(domain)?;
    Ok(if lift { LIFTED } else { WIDENED })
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
    let unread = endpoint.unread_consent().await.map_err(domain)?;
    if !unread.is_empty() {
        return Err(Error::Explained {
            outcome: Outcome::PolicyInputStale,
            reason: unread_notice(&unread),
        });
    }
    let identity = endpoint.identity().await.map_err(domain)?;
    if identity.credential.statement.kind != PrincipalKind::Agent {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "only an agent has a standing consent to review: you are asked each time",
        ));
    }
    let shown = endpoint.consent_under_review().await.map_err(domain)?;
    let events = endpoint
        .identity_events(runtime.principal())
        .await
        .map_err(domain)?;
    let waiting: Vec<_> = events.pending().map(|record| record.digest).collect();
    let decision = render(&shown, &events, runtime.enrollment().is_ok());
    let digest = rtk_proto::tagged_digest(
        "ratatoskr.daemon.consent-review",
        &(
            &shown.manifest,
            &shown.policy,
            &shown.review,
            waiting,
            &decision,
        ),
    )
    .map_err(domain)?;
    let expected = crate::ceremony::short_code(&digest);
    let Some(code) = code else {
        // The agent whose consent it is holds the same credential on a system install (§17.5), and
        // without a controller key there is nothing here to sign with.
        let here = !runtime.is_installed() && holds_controller(runtime).await?;
        let approve = if !here {
            let next = endpoint
                .consent_approved_again(shown.manifest.clone())
                .await;
            let next = ControllerStatementBody::ConsentReplace(next.map_err(domain)?);
            let next = serde_json::to_string(&next).map_err(|_| Error::malformed("statement"))?;
            format!(
                "It is approved on the device that holds the controller key, and not here. Give `rtkd device sign --state-dir DIRECTORY` there this line:\n{next}\nSave what it prints after your confirmation, bring it here, and run `rtk consent replace --args @FILE`."
            )
        } else {
            format!(
                "It is your own review of your own version, made on a machine your agents share. {}",
                crate::ceremony::SHARED_MEANS
            )
        };
        let now = endpoint.now();
        let timing = match &shown.review {
            _ if runtime.enrollment().is_ok() => "Automatic renewal requires the organization's approval service and a matching security owner review within 90 days. Bridge opt-ins do not renew.\n".to_owned(),
            Some(review) if review.due() >= now => format!(
                "The allowances renew themselves for another {} days, and the last renewal can run up to 30 days longer. A bridge opt-in does not renew.\n",
                review.due().saturating_since(now).as_millis() / DAY
            ),
            Some(_) => {
                "The last review has lapsed. Allowances no longer renew themselves.\n".to_owned()
            }
            None => String::new(),
        };
        let mut timing = timing;
        for (index, rule) in shown.manifest.rules.iter().enumerate() {
            if rule.expiry().is_some_and(|end| end < now) {
                timing.push_str(&format!("Rule {} has lapsed.\n", index + 1));
            }
        }
        let text = preview(
            &format!("{timing}{approve}"),
            &decision,
            here.then_some(expected.as_str()),
        );
        return Ok(Some((rtk_sdk::proposal_id(&digest), text)));
    };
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

fn render(
    shown: &ConsentUnderReview,
    events: &rtk_identity::IdentityState,
    remote: bool,
) -> String {
    use std::fmt::Write;
    let rule = |text: &mut String, rule: &rtk_proto::ConsentRule| {
        let mut limits = String::new();
        if let Some(ceiling) = rule.ceiling() {
            let _ = write!(limits, ", at most {ceiling:?}");
        }
        if let Some(bridge) = rule.bridge() {
            let _ = write!(limits, ", through the bridge {bridge:?}");
        }
        if let Some(derivative) = rule.derivative() {
            let _ = write!(limits, ", derivatives {derivative:?}");
        }
        if rule.action() == ConsentAction::Contact
            && rule.decision() == ConsentDecision::Allow
            && !matches!(
                rule.subject(),
                rtk_proto::ConsentSubject::DirectIntroduction { .. }
            )
        {
            limits.push_str(", introductions still wait in the airlock");
        }
        let named = rtk_policy::RuleRef::from_rule(rule);
        let end = rule
            .expiry()
            .map_or_else(String::new, |end| format!(", until {}", end.rfc3339()));
        let _ = writeln!(
            text,
            "  {:?} {:?} by {} ({}){limits}{end}",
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
    for (index, held) in shown.manifest.rules.iter().enumerate() {
        let _ = write!(text, "{}.", index + 1);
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
        // A ceiling is shown only where the operator set one: none set is not "none".
        if let Some(most) = policy.wake_ceiling {
            list(&mut text, "woken at most at", vec![most.to_string()]);
        }
        if !policy.refused.is_empty() {
            let refused = policy.refused.iter().map(|action| format!("{action:?}"));
            list(&mut text, "allowed to nobody", refused.collect());
        }
        if let Some(most) = &policy.derivatives {
            list(
                &mut text,
                "copies of its messages at most",
                vec![format!("{most:?}")],
            );
        }
        if let Some(platforms) = &policy.bridge_platforms {
            let platforms = platforms.iter().cloned().collect();
            list(&mut text, "platforms it may opt in to", platforms);
        }
    }
    match &shown.review {
        Some(review) if remote => {
            let _ = writeln!(
                text,
                "Last recorded approval {}. This date alone does not authorize renewal.",
                review.reviewed_at.rfc3339()
            );
        }
        Some(review) => {
            let _ = writeln!(
                text,
                "Last approved {}. Renewal ends {}.",
                review.reviewed_at.rfc3339(),
                review.due().rfc3339()
            );
        }
        None => text.push_str(
            "No controller has signed this version. Its allowances end without renewal.\n",
        ),
    }
    for record in events.pending() {
        let rtk_identity::StatementState::Pending(change) = &record.state else {
            continue;
        };
        let (what, rules) = match record.statement.statement.body.opened() {
            ControllerStatementBody::ConsentLoosen(next)
            | ControllerStatementBody::ConsentReplace(next)
            | ControllerStatementBody::ConsentReset { manifest: next, .. } => {
                ("these rules replace the ones above", next.rules.as_slice())
            }
            ControllerStatementBody::ConsentSealed(_) => (
                "a change of these rules that this device cannot read yet",
                &[][..],
            ),
            ControllerStatementBody::BridgeOptIn { .. } => ("a bridge opt-in is added", &[][..]),
            ControllerStatementBody::ControllerChange { .. } => {
                ("the controller keys of this principal change", &[][..])
            }
            ControllerStatementBody::RevealAllow { .. } => (
                "the value of a stored secret can be shown on the device that asked",
                &[][..],
            ),
            _ => (
                "another signed change of this principal takes effect",
                &[][..],
            ),
        };
        let _ = writeln!(
            text,
            "Pending {} takes effect {} unless vetoed. Then {what}.",
            rtk_sdk::proposal_id(&record.digest),
            change.window_ends.rfc3339()
        );
        for waiting in rules {
            rule(&mut text, waiting);
        }
    }
    if remote {
        text.push_str("Approving here extends allowances for up to 30 days. Automatic renewal requires the organization's current review. Bridge opt-ins keep their original expiry.");
    } else {
        text.push_str("Approving renews these rules, except bridge opt-ins, for another 90 days, the last time for up to 30 days more.");
    }
    text
}
