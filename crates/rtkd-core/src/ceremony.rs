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
    /// The person answers with a security key instead of a code.
    #[serde(default)]
    pub key: Option<KeyAnswer>,
    /// The proposal itself, where it waits elsewhere, such as at an organization's authority. What
    /// the key signed is then handed back and not carried out here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given: Option<rtk_api::dto::Rce<rtk_proto::Proposal>>,
}

/// How a person answers with a security key.
#[cfg(any(unix, windows))]
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAnswer {
    /// Hand over what is to be shown and signed.
    Show,
    /// What the key signed.
    Touched(crate::security_key::Touched),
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
pub(crate) const SHARED_MEANS: &str = "An answer in this shell counts as made without a separated confirmation: any program of your account, an agent too, could give the same one. Whatever asks for a separate confirmation refuses it with `separation-required`. For a separate one, answer on a device of yours that no agent can reach. If you have none, run `rtk enroll --add-device` here and `rtkd device join` on another machine of yours. Or let your agents use another account of this computer than you do (`sudo rtkd install --system --operator AGENTS --person YOU`) and answer with a security key.";

/// How a person decides apart from their agents, for whoever was told `separation-required`.
#[cfg(any(unix, windows))]
#[cfg(not(windows))]
const WAYS_OUT: &str = "There are two ways. On a second device: `rtk enroll --add-device` here, `rtkd device join` there, and then `rtkd device confirm` there. On this computer with a security key: `sudo rtkd install --system --operator AGENTS --person YOU` keeps your agents in another account than yours, and `rtk enroll --security-key` in yours makes the key your controller";
/// The way to a second device, for a decision that no touch on this computer makes.
#[cfg(any(unix, windows))]
pub(crate) const SECOND_DEVICE: &str =
    "If you have no such device, run `rtk enroll --add-device` here and `rtkd device join` there";
/// Windows has no installation that keeps agents apart from a person by their accounts.
#[cfg(windows)]
const WAYS_OUT: &str = "There is one way on Windows: a second device. Run `rtk enroll --add-device` here, `rtkd device join` there, and then `rtkd device confirm` there";

/// What the touch of a security key is worth here, for whoever is asked for one (§25 B3).
#[cfg(any(unix, windows))]
pub(crate) async fn touch_means(
    runtime: &crate::endpoint::EndpointRuntime,
) -> crate::Result<String> {
    let worth = runtime
        .endpoint()
        .touch_separation()
        .await
        .map_err(crate::ops::domain)?;
    Ok(if worth == ControllerSeparation::Cc3 {
        format!(
            "A touch counts here as made {SHARED_LABEL}. It shows that somebody was there. It does not show what they read, because an agent of your account can change what this screen shows. An approval that needs a person refuses it. {WAYS_OUT}."
        )
    } else {
        "A touch counts here as your own decision, apart from your agents: this installation keeps them out of your account. Touch the key only in your own session. What asks for it in the account of your agents can show you one thing and have another signed.".to_owned()
    })
}

/// Hand `proposal` to the person's session, which shows it and asks their security key.
#[cfg(any(unix, windows))]
pub(crate) async fn show_for_key(
    runtime: &crate::endpoint::EndpointRuntime,
    proposal: &rtk_proto::Proposal,
    who: String,
) -> crate::Result<crate::security_key::Shown> {
    let malformed = |_| crate::Error::malformed("decision");
    let endpoint = runtime.endpoint();
    let set = endpoint
        .controller_set()
        .await
        .map_err(crate::ops::domain)?;
    let keys = set
        .keys()
        .iter()
        .filter(|key| matches!(key, rtk_proto::KeyMaterial::Passkey { .. }))
        .map(|key| rtk_api::dto::Rce::new(key).map_err(malformed))
        .collect::<crate::Result<_>>()?;
    Ok(crate::security_key::Shown {
        proposal: rtk_api::dto::Rce::new(proposal).map_err(malformed)?,
        who,
        worth: touch_means(runtime).await?,
        device: runtime.device(),
        at: endpoint.now(),
        keys,
    })
}

/// Sign, as this device, what a person decided by touching a security key. Every endpoint checks the
/// key's own signature in it and judges what it is worth; what is said here is only sooner. The flag
/// says that it releases the recovery code, which whoever asked for that carries out.
#[cfg(any(unix, windows))]
pub(crate) async fn confirm_by_key(
    runtime: &crate::endpoint::EndpointRuntime,
    proposal: &rtk_proto::Proposal,
    touched: &crate::security_key::Touched,
    decline: bool,
) -> crate::Result<(rtk_proto::Signed<rtk_proto::CeremonyConfirmation>, bool)> {
    // In the agents' own account they choose what the person sees before the touch.
    if runtime.is_installed() && !crate::api::by_the_person() {
        return Err(crate::Error::refused(
            Outcome::SeparationRequired,
            "on a system install a security key answers only from the account the installation names for the person",
        ));
    }
    // None for a decision that is not the endpoint's own: a secret's, an organization's, a bridge's.
    // All of those need a separate confirmation.
    let decision = rtk_sdk::proposal_decision(proposal).ok();
    let recovery = matches!(decision, Some(rtk_sdk::TypedDecision::RecoverySetup(_)));
    if !recovery && let Some(who) = decision.as_ref().and_then(decided_elsewhere) {
        return Err(crate::Error::refused(Outcome::SeparationRequired, who));
    }
    if touched.secret_grants.len() > crate::ops::secret::MAX_GRANTS {
        return Err(crate::Error::malformed("secret controller grant bounds"));
    }
    let grants = touched
        .secret_grants
        .iter()
        .map(|grant| {
            grant
                .decode()
                .map_err(|_| crate::Error::malformed("controller grant"))
        })
        .collect::<crate::Result<Vec<_>>>()?;
    let (_, digest) = crate::security_key::rendered(proposal, &grants)?;
    if !decline
        && (recovery
            || matches!(
                decision,
                None | Some(rtk_sdk::TypedDecision::HumanApproval(_))
            ))
        && runtime
            .endpoint()
            .touch_separation()
            .await
            .map_err(crate::ops::domain)?
            == ControllerSeparation::Cc3
    {
        return Err(crate::Error::Explained {
            outcome: Outcome::SeparationRequired,
            reason: format!(
                "what needs a decision apart from your agents refuses a touch on this computer: an agent of your account can change what you were shown. {WAYS_OUT}"
            ),
        });
    }
    let presence = touched
        .presence
        .decode()
        .map_err(|_| crate::Error::malformed("security key signature"))?;
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::PresenceStatement {
            proposal: proposal.id,
            class: proposal.class,
            decision: if decline {
                rtk_proto::CeremonyDecision::Decline
            } else {
                rtk_proto::CeremonyDecision::Confirm
            },
            rendered: digest,
            device: runtime.device(),
            confirmed_at: touched.confirmed_at,
        }
        .confirmed_with(presence),
        &crate::second_device::device_key(runtime)?,
    )
    .map_err(crate::ops::domain)?;
    Ok((confirmation, recovery))
}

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
            "on a system install the person decides on their own device, with `rtkd device confirm` there, or with their security key from the account the installation names for them, with `rtk --service endpoint confirm PROPOSAL --security-key`",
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
        return Err(crate::Error::Explained {
            outcome: Outcome::SeparationRequired,
            reason: format!("{APPROVES_ELSEWHERE}. {WAYS_OUT}"),
        });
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

/// How what `confirmation` carried out is reported, where it was not separated (§25 B3).
#[cfg(any(unix, windows))]
pub(crate) async fn label(
    runtime: &crate::endpoint::EndpointRuntime,
    confirmation: &rtk_proto::CeremonyConfirmation,
) -> crate::Result<String> {
    Ok(match confirmation.channel {
        rtk_proto::CeremonyChannel::SeparateDevice => String::new(),
        rtk_proto::CeremonyChannel::SharedShell => format!(" {SHARED_LABEL}"),
        rtk_proto::CeremonyChannel::HardwareAuthenticator(_) => {
            let worth = runtime.endpoint().touch_separation().await;
            if worth.map_err(crate::ops::domain)? == ControllerSeparation::Cc3 {
                format!(
                    " {SHARED_LABEL}: the security key shows that somebody was there, not what they were shown"
                )
            } else {
                String::new()
            }
        }
    })
}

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
