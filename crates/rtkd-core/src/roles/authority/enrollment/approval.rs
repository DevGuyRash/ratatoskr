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
    match approve(state, reference, arguments).await {
        Ok(result) => crate::api::completed(rtk_api::OperationId::Enroll, result),
        Err(failure) => reported(failure),
    }
}

async fn approve(
    state: &std::path::Path,
    reference: &str,
    arguments: &[u8],
) -> Result<rtk_api::dto::EnrollmentResult, AuthorityFailure> {
    use crate::secret_confirmation::{DeviceInput, decision_deadline};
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
    if !state.join("endpoint.db").is_file() || !state.join("remote-broker.rce").is_file() {
        return Err(denied());
    }
    let runtime = EndpointRuntime::open(state).await?;
    let identity = runtime.endpoint().identity().await.map_err(domain)?;
    let provision = runtime.enrollment()?;
    let now = runtime.endpoint().now();
    if identity.credential.statement.kind != PrincipalKind::Human
        || identity.credential.statement.org != provision.anchor.org
        || identity.credential.statement.expiry <= now
        || !provision.anchor.authorities.contains(&identity.authority)
        || selection.device == runtime.device()
        || selection.plan.kind != PrincipalKind::Agent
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
    let mut input = DeviceInput::stdin();
    eprintln!("Enter the agent's ten-character device code on this separate human device.");
    let line = Zeroizing::new(
        input
            .line(tokio::time::Instant::now() + std::time::Duration::from_secs(600))
            .await?,
    );
    let code = std::str::from_utf8(&line)
        .map_err(|_| malformed())?
        .trim_end();
    if !valid_code(code) {
        return Err(malformed());
    }
    let request = Signed::sign(
        rtk_authority::CodeSelection {
            code_digest: rtk_crypto::sha256(code.as_bytes()),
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
        || proposal.expiry.saturating_since(now) > rtk_authority::DEVICE_CODE_LIFETIME
        || decision.plan != selection.plan
        || decision.certificate.device != selection.device
        || decision.certificate.principal != selection.plan.principal
        || decision.certificate.admitted_by != Admitter::Device(runtime.device())
    {
        return Err(denied());
    }
    let rendered = decision.render()?;
    let digest = rendered_digest(&proposal, &rendered).map_err(domain)?;
    let text = data_encoding::HEXLOWER.encode(&digest.0);
    eprintln!(
        "Compare code {code} and the device and principal IDs with the agent.\n{rendered}\nTo approve, type CONFIRM {text}"
    );
    if input
        .confirmed_by_human(&text, decision_deadline(&runtime, &proposal))
        .await
        .is_err()
    {
        let mut failure = AuthorityFailure::of(Outcome::CeremonyRequired);
        failure.proposal = Some(proposal.id);
        return Err(failure);
    }
    let confirmation = Signed::sign(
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
    .map_err(domain)?;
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
    Ok(rtk_api::dto::EnrollmentResult {
        device: selection.device,
        proposal: Some(proposal.id),
        credential: Some(rtk_api::dto::Rce::new(&result.credential).map_err(|_| malformed())?),
        ..crate::identity::result(&runtime)
    })
}
