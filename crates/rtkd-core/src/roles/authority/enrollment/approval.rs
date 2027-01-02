//! Separate human device-code ceremony over the pinned org connection (§4.2, §20.1).
use super::super::domain;
use super::{AuthorityFailure, AuthorityResponse, Client, Step, reported, ticket_id, valid_code};
use crate::{Result as DaemonResult, endpoint::EndpointRuntime};
use rtk_crypto::KeyStore;
use rtk_proto::Signed;
use rtk_types::Outcome;
use serde::Deserialize;
use zeroize::Zeroizing;

/// Run only on a separately enrolled human device with a private user session
/// (§20.1). No daemon API or agent request can operate the local signing prompt.
pub async fn approve_device_code(
    state: &std::path::Path,
    reference: &str,
    arguments: &[u8],
) -> DaemonResult<serde_json::Value> {
    if !state.join("endpoint.db").is_file() || !state.join("remote-broker.rce").is_file() {
        return reported(AuthorityFailure::of(Outcome::PolicyDenied));
    }
    let runtime = EndpointRuntime::open(state).await?;
    let mut input = crate::secret_confirmation::DeviceInput::stdin();
    let code = read_code(&mut input).await?;
    outcome(
        approve(
            &runtime,
            reference,
            arguments,
            rtk_crypto::sha256(code.as_bytes()),
            Channel::Separate(input, code),
        )
        .await,
    )
}

pub(crate) async fn read_code(
    input: &mut crate::secret_confirmation::DeviceInput,
) -> DaemonResult<Zeroizing<String>> {
    eprintln!("Enter the agent's ten-character device code on this human device.");
    let line = Zeroizing::new(
        input
            .line(tokio::time::Instant::now() + std::time::Duration::from_secs(600))
            .await?,
    );
    let code = std::str::from_utf8(&line)
        .map_err(|_| crate::Error::malformed("device code"))?
        .trim_end();
    if !valid_code(code) {
        return Err(crate::Error::malformed("device code"));
    }
    Ok(Zeroizing::new(code.to_owned()))
}

enum Channel {
    Separate(crate::secret_confirmation::DeviceInput, Zeroizing<String>),
    Key(Option<crate::security_key::Touched>),
}

fn outcome(result: Result<serde_json::Value, AuthorityFailure>) -> DaemonResult<serde_json::Value> {
    match result {
        Ok(value) => Ok(value),
        Err(failure) => reported(failure),
    }
}

pub(crate) async fn by_key(
    runtime: &EndpointRuntime,
    reference: &str,
    selection: serde_json::Value,
    digest: [u8; 32],
    touch: Option<crate::security_key::Touched>,
) -> DaemonResult<serde_json::Value> {
    let arguments =
        serde_json::to_vec(&selection).map_err(|_| crate::Error::malformed("enrollment plan"))?;
    let endpoint = runtime.endpoint();
    let session = runtime.sequencer().await?;
    endpoint.sync_identity(&session).await.map_err(domain)?;
    if endpoint.touch_separation().await.map_err(domain)? == rtk_types::ControllerSeparation::Cc3 {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Enrollment,
            "device code approval requires a separated session",
            outcome = Outcome::SeparationRequired
        );
        return Err(crate::Error::refused(
            Outcome::SeparationRequired,
            "approve on a separate human device or in the installed person's isolated session",
        ));
    }
    outcome(approve(runtime, reference, &arguments, digest, Channel::Key(touch)).await)
}

async fn approve(
    runtime: &EndpointRuntime,
    reference: &str,
    arguments: &[u8],
    code_digest: [u8; 32],
    channel: Channel,
) -> Result<serde_json::Value, AuthorityFailure> {
    use crate::secret_confirmation::decision_deadline;
    use rtk_proto::{
        Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
        PrincipalKind, rendered_digest,
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Selection {
        device: rtk_types::DeviceId,
        plan: rtk_authority::EnrollmentPlan,
    }
    let ticket = ticket_id(reference)?;
    let malformed = || AuthorityFailure::of(Outcome::Malformed);
    let denied = || AuthorityFailure::of(Outcome::PolicyDenied);
    let selection: Selection = serde_json::from_slice(arguments).map_err(|_| malformed())?;
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    let provision = runtime.enrollment()?;
    let now = runtime.endpoint().now();
    if identity.credential.statement.kind != PrincipalKind::Human
        || identity.credential.statement.org != provision.anchor.org
        || identity.credential.statement.expiry <= now
        || !provision.anchor.names(&identity.authority)
        || selection.device == runtime.device()
        || !selection.plan.is_headless()
    {
        return Err(denied());
    }
    let key = runtime
        .identity_keys()?
        .signing_key(rtk_sdk::DEVICE_KEY)
        .map_err(domain)?
        .ok_or_else(denied)?;
    if key.verifying_key() != identity.certificate.statement.device_key {
        return Err(denied());
    }
    let client = Client::new(provision)?;
    let request = Signed::sign(
        rtk_authority::CodeSelection {
            code_digest,
            plan: selection.plan.clone(),
            approver: runtime.device(),
            expiry: runtime
                .endpoint()
                .now()
                .saturating_add(rtk_authority::DEVICE_CODE_LIFETIME),
        },
        &key,
    )
    .map_err(domain)?;
    let (AuthorityResponse::Proposal(proposal), None) =
        client.call(Step::Select(Box::new(request)), None).await?
    else {
        return Err(malformed());
    };
    let decision: rtk_authority::DeviceCodeDecision =
        rtk_codec::from_slice(&proposal.decision).map_err(|_| malformed())?;
    let now = runtime.endpoint().now();
    if proposal.id != decision.proposal_id(ticket)?
        || proposal.principal != runtime.principal()
        || proposal.class != CeremonyClass::ApproveOnRedeem
        || proposal.expiry <= now
        || proposal
            .expiry
            .is_ahead_of(now.saturating_add(rtk_authority::DEVICE_CODE_LIFETIME))
        || decision.plan != selection.plan
        || decision.certificate.device != selection.device
        || decision.certificate.principal != selection.plan.principal
        || decision.certificate.admitted_by != Admitter::Device(runtime.device())
    {
        return Err(denied());
    }
    let confirmation = match channel {
        Channel::Key(None) => {
            let shown = crate::ceremony::show_for_key(
                runtime,
                &proposal,
                "Compare the agent device and principal IDs with the requesting machine.".into(),
            )
            .await?;
            return serde_json::to_value(shown).map_err(|_| malformed());
        }
        Channel::Key(Some(touch)) => {
            let (confirmation, _) =
                crate::ceremony::confirm_by_key(runtime, &proposal, &touch, false).await?;
            runtime
                .endpoint()
                .confirming_device(runtime.principal(), &confirmation.statement)
                .await
                .map_err(domain)?;
            confirmation
        }
        Channel::Separate(mut input, code) => {
            let rendered = decision.render()?;
            let digest = rendered_digest(&proposal, &rendered).map_err(domain)?;
            let shown_code = code.as_str();
            if input
                .confirmed_by_human(decision_deadline(runtime, &proposal), |typed| {
                    eprintln!(
                        "Compare code {shown_code} and the device and principal IDs with the agent.\n{rendered}\nTo approve, type CONFIRM {typed}"
                    );
                    Ok(())
                })
                .await
                .is_err()
            {
                let mut failure = AuthorityFailure::of(Outcome::CeremonyRequired);
                failure.proposal = Some(proposal.id);
                return Err(failure);
            }
            Signed::sign(
                CeremonyConfirmation {
                    proposal: proposal.id,
                    class: proposal.class,
                    decision: CeremonyDecision::Confirm,
                    rendered: digest,
                    channel: CeremonyChannel::SeparateDevice,
                    device: runtime.device(),
                    confirmed_at: runtime.endpoint().now(),
                },
                &key,
            )
            .map_err(domain)?
        }
    };
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Enrollment,
        "submitting confirmed device admission"
    );
    let certificate = Signed::sign(decision.certificate, &key).map_err(domain)?;
    let request = Step::Confirm(
        ticket,
        Box::new(confirmation),
        Box::new(certificate.clone()),
    );
    let (AuthorityResponse::Enrolled(result), None) = client.call(request, None).await? else {
        return Err(malformed());
    };
    if result.certificate != certificate
        || result.credential.statement.principal_id != selection.plan.principal
        || result.credential.statement.org != provision.anchor.org
        || !provision
            .anchor
            .authorities
            .iter()
            .any(|a| result.credential.verify(&a.key).is_ok())
    {
        return Err(denied());
    }
    crate::api::completed(
        rtk_api::OperationId::Enroll,
        rtk_api::dto::EnrollmentResult {
            device: selection.device,
            proposal: Some(proposal.id),
            credential: Some(rtk_api::dto::Rce::new(&result.credential).map_err(|_| malformed())?),
            ..crate::identity::result(runtime)
        },
    )
    .map_err(Into::into)
}
