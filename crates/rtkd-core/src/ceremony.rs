//! §20.1 unavailability decisions. The Part B conforming client renders/signs proposals; no
//! method here accepts a boolean, TTY presence, or API request as completed human consent.
use crate::platform::PlatformReport;
use rtk_types::{ControllerSeparation, Outcome, ProposalId};
use serde::Serialize;

/// A person's decision made in a shell of this machine.
#[cfg(any(unix, windows))]
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellDecision {
    /// The code printed under the rendered decision; without one nothing is decided.
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub decline: bool,
}

/// What a person has to read before deciding `proposal`, and the code that names exactly it.
#[cfg(any(unix, windows))]
pub(crate) async fn shown(
    runtime: &crate::endpoint::EndpointRuntime,
    proposal: ProposalId,
) -> crate::Result<(rtk_sdk::RenderedProposal, String)> {
    let rendered = runtime
        .endpoint()
        .proposal(proposal)
        .await
        .map_err(crate::ops::domain)?;
    let code = short_code(&rendered.digest.0);
    Ok((rendered, code))
}

/// The people a decision is about whom its text names by nothing but their IDs. What an invitation in
/// the airlock says of its sender is part of its text.
#[cfg(any(unix, windows))]
pub(crate) fn people(
    decision: &rtk_sdk::TypedDecision,
) -> std::collections::BTreeSet<rtk_types::PrincipalId> {
    use rtk_links::admission::AdmissionContext;
    use rtk_sdk::TypedDecision;
    match decision {
        TypedDecision::Admission(
            AdmissionContext::Request { requester: who, .. }
            | AdmissionContext::Ticket {
                verb: rtk_links::LinkVerb::JoinGuest,
                principal: who,
                ..
            },
        )
        | TypedDecision::MentionPull { sender: who, .. } => [*who].into(),
        TypedDecision::Identity(rtk_sdk::identity_ops::IdentityDecision::Expel {
            member,
            agents,
            ..
        }) => agents.iter().copied().chain([*member]).collect(),
        TypedDecision::Identity(rtk_sdk::identity_ops::IdentityDecision::EndProbation {
            members,
        }) => members.iter().copied().collect(),
        TypedDecision::OutgoingInvitation { invitation } => [invitation.statement.invitee].into(),
        TypedDecision::DestinationGrowth(growth) => {
            growth.added.iter().map(|added| added.principal).collect()
        }
        TypedDecision::Reinitialize(recovery) => recovery
            .plan
            .survivors
            .iter()
            .copied()
            .chain([recovery.owner])
            .chain(recovery.left_out.iter().copied())
            .chain(recovery.plan.excluded.iter().copied())
            .chain(recovery.named)
            .collect(),
        _ => Default::default(),
    }
}

/// The code a person copies to name what they read: eight characters of its digest.
#[cfg(any(unix, windows))]
pub(crate) fn short_code(digest: &[u8; 32]) -> String {
    code(&digest[..5])
}

/// Bytes as a person copies them.
#[cfg(any(unix, windows))]
pub(crate) fn code(bytes: &[u8]) -> String {
    data_encoding::BASE32_NOPAD
        .encode(bytes)
        .to_ascii_lowercase()
}

/// The 80 bits a person compares across devices (§4.3, §4.6).
#[cfg(any(unix, windows))]
pub(crate) fn comparison(digest: &[u8; 32]) -> String {
    code(&digest[..10])
        .as_bytes()
        .chunks(4)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("-")
}

/// What somebody reads before they answer in a shell of this machine: what such an answer is worth
/// and how to get a separate one (§20.1). `rtk-e2e` finds [`SHARED_LABEL`] in it and in the receipt.
#[cfg(any(unix, windows))]
pub(crate) const SHARED_MEANS: &str = "An answer in this shell counts as made without a separated confirmation: any program of your account, an agent too, could give the same one. Whatever asks for a separate confirmation refuses it with `separation-required`. For a separate one, answer on a device of yours that no agent can reach. If you have none, run `rtk enroll --add-device` here and `rtkd device join` on another machine of yours.";

/// Why the caller of this shell cannot decide here, whatever the decision. An agent has no decision
/// to make: its controller answers for it.
#[cfg(any(unix, windows))]
async fn nobody_decides_here(
    runtime: &crate::endpoint::EndpointRuntime,
) -> crate::Result<Option<&'static str>> {
    // Whoever calls an installed service has its operator's credential, which their agents hold
    // too (§17.5): this shell is nobody's own channel there.
    if runtime.is_installed() {
        return Ok(Some(
            "on a system install the person decides on their own device: use `rtkd device confirm` there",
        ));
    }
    let identity = runtime
        .endpoint()
        .identity()
        .await
        .map_err(crate::ops::domain)?;
    Ok(
        (identity.credential.statement.kind != rtk_proto::PrincipalKind::Human)
            .then_some("an agent's controller decides this, not the agent"),
    )
}

/// Who decides instead, for a decision that no shell of this machine completes.
#[cfg(any(unix, windows))]
fn decided_elsewhere(decision: &rtk_sdk::TypedDecision) -> Option<&'static str> {
    match decision {
        rtk_sdk::TypedDecision::RecoverySetup(_) => Some(
            "whoever holds the recovery code is this principal: save it from a device of your own that runs no agent",
        ),
        rtk_sdk::TypedDecision::ControllerStatement(_) => Some(CONTROLLERS_SIGN),
        _ => None,
    }
}

/// How the caller of this shell can answer `rendered`, to be read before they do.
#[cfg(any(unix, windows))]
pub(crate) async fn how_to_answer(
    runtime: &crate::endpoint::EndpointRuntime,
    decision: &rtk_sdk::TypedDecision,
    code: &str,
) -> crate::Result<String> {
    if let Some(who) = nobody_decides_here(runtime)
        .await?
        .or_else(|| decided_elsewhere(decision))
    {
        return Ok(format!("It is not decided here: {who}."));
    }
    let approval = if matches!(decision, rtk_sdk::TypedDecision::HumanApproval(_)) {
        format!("{APPROVES_ELSEWHERE}. Here you can only decline it.\n")
    } else {
        String::new()
    };
    Ok(format!("{SHARED_MEANS}\n{approval}\nCode: {code}"))
}

/// Sign what a person decided about `proposal` in a shell of this machine (§20.1). No program of
/// the same account is kept from this path, so the confirmation says it was made in a shared
/// shell, and whatever needs a separated channel refuses it.
#[cfg(any(unix, windows))]
pub(crate) async fn confirm_in_shell(
    runtime: &crate::endpoint::EndpointRuntime,
    proposal: ProposalId,
    code: &str,
    decline: bool,
) -> crate::Result<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>> {
    use rtk_crypto::KeyStore;
    let refused = |why| crate::Error::refused(Outcome::SeparationRequired, why);
    if let Some(who) = nobody_decides_here(runtime).await? {
        return Err(refused(who));
    }
    let (rendered, expected) = shown(runtime, proposal).await?;
    let decision = rtk_sdk::proposal_decision(&rendered.proposal).map_err(crate::ops::domain)?;
    if let Some(who) = decided_elsewhere(&decision) {
        return Err(refused(who));
    }
    // No space and no organization can let an approval that needs a person be given here (§25 F1).
    if !decline && matches!(decision, rtk_sdk::TypedDecision::HumanApproval(_)) {
        return Err(refused(APPROVES_ELSEWHERE));
    }
    if !code.trim().eq_ignore_ascii_case(&expected) {
        return Err(crate::Error::denied(
            "the code does not belong to this decision",
        ));
    }
    let key = runtime
        .identity_keys()?
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(crate::ops::domain)?
        .ok_or_else(|| crate::Error::refused(Outcome::NotAdmitted, "device key"))?;
    rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            decision: if decline {
                rtk_proto::CeremonyDecision::Decline
            } else {
                rtk_proto::CeremonyDecision::Confirm
            },
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SharedShell,
            device: runtime.device(),
            confirmed_at: runtime.endpoint().now(),
        },
        &key,
    )
    .map_err(crate::ops::domain)
}
#[derive(Clone, Debug, Serialize)]
pub struct CeremonyStatus {
    pub proposal: ProposalId,
    pub outcome: Outcome,
    pub label: &'static str,
    pub reason: &'static str,
}
/// Where a decision of the controllers is completed, for whoever tries to confirm it as a device.
#[cfg(any(unix, windows))]
pub(crate) const CONTROLLERS_SIGN: &str = "the controllers sign this decision: give the proposal to `rtkd device sign` on the device that holds their keys, and what it prints to the command that asked for it";
/// Why an approval that needs a person is never given in a shell of this machine.
#[cfg(any(unix, windows))]
const APPROVES_ELSEWHERE: &str = "an approval that needs a person counts only from a device of theirs that no agent can reach: give the proposal to `rtkd device confirm` there";
pub(crate) const SHARED_LABEL: &str = "without a separated confirmation";

pub fn unavailable(
    proposal: ProposalId,
    report: &PlatformReport,
    human_approval: bool,
) -> CeremonyStatus {
    if report.cc.class == ControllerSeparation::Cc3 {
        CeremonyStatus {
            proposal,
            outcome: if human_approval {
                Outcome::SeparationRequired
            } else {
                Outcome::CeremonyRequired
            },
            label: SHARED_LABEL,
            reason: "no channel the agent cannot drive; dependent ceremony capabilities unavailable",
        }
    } else {
        CeremonyStatus {
            proposal,
            outcome: Outcome::CeremonyRequired,
            label: "ceremony required",
            reason: "a conforming client must render and sign this proposal; API and TTY are not confirmation",
        }
    }
}
