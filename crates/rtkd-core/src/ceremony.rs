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
        | TypedDecision::MentionPull { sender: who, .. }
        | TypedDecision::Identity(rtk_sdk::identity_ops::IdentityDecision::Expel { member: who }) => {
            [*who].into()
        }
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

/// Sign what a person decided about `proposal` in a shell of this machine (§20.1). No program of
/// the same account is kept from this path, so the confirmation says it was made in a shared
/// shell, and whatever needs a separated channel refuses it. An agent has no decision to make
/// here: its controller answers for it.
#[cfg(any(unix, windows))]
pub(crate) async fn confirm_in_shell(
    runtime: &crate::endpoint::EndpointRuntime,
    proposal: ProposalId,
    code: &str,
    decline: bool,
) -> crate::Result<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>> {
    use rtk_crypto::KeyStore;
    // Whoever calls an installed service has its operator's credential, which their agents hold
    // too (§17.5): this shell is nobody's own channel there.
    if runtime.is_installed() {
        return Err(crate::Error::refused(
            Outcome::SeparationRequired,
            "on a system install the person decides on their own device: use `rtkd device confirm` there",
        ));
    }
    let identity = runtime
        .endpoint()
        .identity()
        .await
        .map_err(crate::ops::domain)?;
    if identity.credential.statement.kind != rtk_proto::PrincipalKind::Human {
        return Err(crate::Error::refused(
            Outcome::SeparationRequired,
            "an agent's controller decides this, not the agent",
        ));
    }
    let (rendered, expected) = shown(runtime, proposal).await?;
    if let rtk_sdk::TypedDecision::RecoverySetup(_) =
        rtk_sdk::proposal_decision(&rendered.proposal).map_err(crate::ops::domain)?
    {
        return Err(crate::Error::refused(
            Outcome::SeparationRequired,
            "whoever holds the recovery code is this principal: save it from a device of your own that runs no agent",
        ));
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
