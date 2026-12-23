//! Native pre-admission device-code exchange (PRD §4.2, spec 02 T-ENR-5).
use super::{
    Authority, AuthorityFailure, AuthorityRequest, AuthorityResponse, FileKeyStore, JournalApplier,
    JournalStore, RequesterKey, Secret, dispatch, opaque, protocol,
};
use crate::{Error, Result as DaemonResult, endpoint::EndpointRuntime};
use rtk_crypto::KeyStore;
use rtk_identity::{EnrollmentProof, EnrollmentTicketId};
use rtk_proto::{Frame, FrameBody, Signed};
use rtk_types::HasOutcome;
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
mod approval;
mod broker;
pub use approval::approve_device_code;
pub use broker::enrollment_broker;
pub(crate) use broker::relay;

/// Private IPC discriminator followed by the broker-derived quota identity and a native frame.
/// Local API frames are restricted to discriminators 0 and 1.
pub(super) const BROKER: u8 = 2;

pub(super) const STANDING: u8 = 3;

pub(super) async fn standing<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    query: &[u8],
) -> Result<(), AuthorityFailure> {
    if service.is_fail_closed() {
        return Err(AuthorityFailure::of(Outcome::TargetUnavailable));
    }
    let (principal, device): (PrincipalId, rtk_types::DeviceId) =
        rtk_codec::from_slice(query).map_err(|_| AuthorityFailure::of(Outcome::Malformed))?;
    let record = service.principal(principal).await?;
    if record.revoked
        || record.revoked_devices.contains(&device)
        || !record
            .devices
            .iter()
            .any(|cert| cert.statement.device == device)
    {
        return Err(AuthorityFailure::of(Outcome::NotAdmitted));
    }
    Ok(())
}

/// Only the two signed human operations and three headless steps have wire forms.
#[derive(Serialize, Deserialize)]
enum Step {
    Begin(PrincipalId),
    Prove(EnrollmentTicketId, Box<EnrollmentProof>),
    Poll(Signed<rtk_authority::DeviceCodePoll>),
    Select(Box<Signed<rtk_authority::CodeSelection>>),
    Confirm(
        EnrollmentTicketId,
        Box<Signed<rtk_proto::CeremonyConfirmation>>,
        Box<Signed<rtk_proto::DeviceCertificate>>,
    ),
}
impl FrameBody for Step {
    const CAP: &'static str = "identity.device-code";
    const OP: &'static str = "enroll";
}

pub(super) async fn answer<P: JournalApplier, J: JournalStore>(
    service: &Authority<P, J, FileKeyStore>,
    sessions: &mut opaque::Sessions,
    remote: &[u8],
) -> Result<(AuthorityResponse, Option<Secret>), AuthorityFailure> {
    let malformed = || AuthorityFailure::of(Outcome::Malformed);
    let (peer, bytes) = remote.split_first_chunk::<32>().ok_or_else(malformed)?;
    let (frame, secret) = protocol::unframe::<Frame>(bytes)?;
    let step = frame.open::<Step>().map_err(|_| malformed())?;
    if service.is_fail_closed() {
        return Err(AuthorityFailure::of(Outcome::TargetUnavailable));
    }
    let request = match step {
        Step::Begin(principal) => AuthorityRequest::BeginDeviceCode(principal),
        Step::Prove(ticket, proof) => AuthorityRequest::ProveDeviceCode {
            ticket,
            proof: *proof,
        },
        Step::Poll(poll) => AuthorityRequest::PollDeviceCode(poll),
        Step::Select(selection) => AuthorityRequest::DeviceCodeProposal(*selection),
        Step::Confirm(ticket, confirmation, certificate) => AuthorityRequest::ApproveDeviceCode {
            ticket,
            confirmation: Some(*confirmation),
            certificate: Some(*certificate),
        },
    };
    let (response, secret) = dispatch(
        service,
        sessions,
        RequesterKey::from_bytes(*peer),
        request,
        secret,
    )
    .await?;
    let AuthorityResponse::DeviceCodeResult(Some(result)) = response else {
        return Ok((response, secret));
    };
    // The archived approval survives restarts and can outlive the device's membership.
    let cert = &result.certificate.statement;
    let record = service.principal(cert.principal).await?;
    let denied = || AuthorityFailure::of(Outcome::NotAdmitted);
    if record.revoked
        || record.revoked_devices.contains(&cert.device)
        || record.enrollment != *result
    {
        return Err(denied());
    }
    let rtk_kt::LookupResult::Found(lookup) = service
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(cert.principal))
        .await?
    else {
        return Err(denied());
    };
    if !lookup.entry.devices.contains(cert)
        || !lookup
            .entry
            .credentials
            .contains(&result.credential.statement)
    {
        return Err(denied());
    }
    let checkpoint = service.kt_checkpoint().await?.ok_or_else(denied)?;
    if checkpoint.head() != &lookup.head {
        return Err(AuthorityFailure::of(Outcome::CasConflict));
    }
    Ok((
        AuthorityResponse::DeviceCodeAdmission {
            result,
            authority: Box::new(record.authority_certificate),
            proof: Box::new(rtk_sdk::KtProof {
                lookup: *lookup,
                checkpoint,
            }),
        },
        None,
    ))
}

struct Client {
    network: rtk_net::Network,
    destination: rtk_net::Destination,
}

impl Client {
    fn new(provision: &crate::endpoint::RemoteBrokerProvision) -> DaemonResult<Self> {
        let host = provision
            .endpoint
            .strip_prefix("wss://")
            .and_then(|u| u.strip_suffix("/v1/ws"))
            .filter(|host| !host.contains(['/', '?']))
            .ok_or_else(|| Error::malformed("device code endpoint"))?;
        let destination =
            rtk_net::Destination::parse(&format!("https://{host}/v1/enrollment/device-code"))
                .map_err(super::domain)?;
        let network = crate::endpoint::pinned_network(
            &destination,
            provision.ca.clone(),
            provision.addresses.clone(),
            None,
        )?;
        Ok(Self {
            network,
            destination,
        })
    }

    async fn call(
        &self,
        step: Step,
        private: Option<&[u8]>,
    ) -> Result<(AuthorityResponse, Option<Secret>), AuthorityFailure> {
        let frame = Frame::wrap(0, &step).map_err(super::domain)?;
        let mut request = rtk_net::HttpRequest::new(
            http::Method::POST,
            self.destination.clone(),
            protocol::frame(&frame, private)?,
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/octet-stream"),
        );
        let response = self
            .network
            .send(
                request,
                rtk_net::Limits {
                    request_bytes: 8192,
                    response_bytes: protocol::MAX_FRAME,
                    ..Default::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(super::domain)?;
        if response.status != http::StatusCode::OK {
            let outcome = match response.status {
                http::StatusCode::TOO_MANY_REQUESTS => Outcome::Overloaded,
                http::StatusCode::NOT_FOUND => Outcome::NotFound,
                http::StatusCode::CONFLICT => Outcome::CasConflict,
                _ => Outcome::TargetUnavailable,
            };
            let mut failure = AuthorityFailure::of(outcome);
            if failure.outcome == Outcome::Overloaded {
                failure.retry_after = response
                    .headers
                    .get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
                    .map(rtk_types::DurationMs::from_secs);
            }
            return Err(failure);
        }
        protocol::decode_reply(&response.body)
    }
}

fn ticket_id(reference: &str) -> DaemonResult<EnrollmentTicketId> {
    let malformed = || Error::malformed("device code reference");
    if reference.len() != 32 {
        return Err(malformed());
    }
    Ok(EnrollmentTicketId(
        data_encoding::HEXLOWER
            .decode(reference.as_bytes())
            .map_err(|_| malformed())?
            .try_into()
            .map_err(|_| malformed())?,
    ))
}

pub(crate) async fn enroll(
    runtime: &EndpointRuntime,
    poll: Option<String>,
    reply: &mut rtk_api::dto::EnrollmentResult,
) -> Result<(), AuthorityFailure> {
    use data_encoding::HEXLOWER;
    let endpoint = runtime.endpoint();
    let provision = runtime.enrollment()?;
    let client = Client::new(provision)?;
    let principal = runtime.principal();
    let denied = || Error::refused(Outcome::NotAdmitted, "device code admission");
    let malformed = || Error::malformed("device code exchange");
    let id = if let Some(reference) = poll {
        let ticket = ticket_id(&reference)?;
        let key = runtime
            .identity_keys()?
            .signing_key(rtk_sdk::DEVICE_KEY)
            .map_err(super::domain)?
            .ok_or_else(denied)?;
        let signed =
            Signed::sign(rtk_authority::DeviceCodePoll { ticket }, &key).map_err(super::domain)?;
        match client.call(Step::Poll(signed), None).await? {
            (AuthorityResponse::DeviceCodeResult(None), None) => ticket,
            (
                AuthorityResponse::DeviceCodeAdmission {
                    result,
                    authority,
                    proof,
                },
                None,
            ) => {
                if result.certificate.statement.principal != principal
                    || result.credential.statement.org != provision.anchor.org
                    || result.credential.statement.kind != rtk_proto::PrincipalKind::Agent
                    || !provision.anchor.authorities.contains(&authority)
                {
                    return Err(denied().into());
                }
                endpoint
                    .install_sponsored_identity(
                        result.certificate,
                        result.credential,
                        *authority,
                        *proof,
                    )
                    .await
                    .map_err(super::domain)?;
                let identity = endpoint.identity().await.map_err(super::domain)?;
                reply.credential =
                    Some(rtk_api::dto::Rce::new(&identity.credential).map_err(|_| malformed())?);
                return runtime.save_bootstrap(identity).map_err(Into::into);
            }
            _ => return Err(malformed().into()),
        }
    } else {
        match endpoint.identity().await {
            Ok(_) => {
                return Err(
                    Error::refused(Outcome::PolicyDenied, "device already enrolled").into(),
                );
            }
            Err(e) if e.outcome() == Outcome::NotAdmitted => {}
            Err(e) => return Err(super::domain(e).into()),
        }
        let (AuthorityResponse::DeviceCode { ticket, user_code }, Some(secret)) =
            client.call(Step::Begin(principal), None).await?
        else {
            return Err(malformed().into());
        };
        let org = provision.anchor.org;
        if ticket.org != org
            || ticket.issuer != rtk_identity::TicketIssuer::Org(org)
            || ticket.mode != rtk_identity::EnrollmentMode::DeviceCode
            || ticket.principal != Some(principal)
            || ticket.expiry <= endpoint.now()
            || !valid_code(&user_code)
        {
            return Err(denied().into());
        }
        let token = super::EnrollmentBearer::from_bytes(&secret)
            .and_then(|bearer| bearer.token())
            .map_err(super::domain)?;
        let proof = endpoint
            .enrollment_proof(&ticket, &token)
            .map_err(super::domain)?;
        if !matches!(
            client
                .call(Step::Prove(ticket.id, Box::new(proof)), Some(&secret))
                .await?,
            (AuthorityResponse::Done, None)
        ) {
            return Err(malformed().into());
        }
        runtime.remember_ticket(&HEXLOWER.encode(&ticket.id.0))?;
        reply.code = Some(user_code);
        ticket.id
    };
    reply.pending_device_code = Some(rtk_api::dto::PendingDeviceCode {
        principal,
        ticket: HEXLOWER.encode(&id.0),
    });
    Ok(())
}

pub(crate) fn reported(failure: AuthorityFailure) -> DaemonResult<serde_json::Value> {
    crate::api::reported_with_retry(
        rtk_api::OperationId::Enroll,
        failure.outcome,
        failure.proposal,
        Some("device code enrollment"),
        failure.retry_after,
    )
}

fn valid_code(code: &str) -> bool {
    code.len() == 10 && code.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}
