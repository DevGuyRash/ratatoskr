//! The authority service's request and reply (PRD §4.2, §4.11; spec 02).
//!
//! A frame is `0 ‖ RCE(value)` or `1 ‖ n:u32 ‖ n secret bytes ‖ RCE(value)`. The secret — an
//! enrollment bearer, an OPAQUE upload or finalization, a web-session credential — never enters a
//! typed value, so nothing that derives `Debug` or is logged can hold it, and every buffer that
//! carries it zeroizes on drop.
use super::opaque::OpaqueOperation;
use crate::{Error, Result};
use rtk_authority::{
    AuthorityFeed, AuthorityFeedRequest, CodeSelection, DeviceCodePoll, EnrollmentResult,
    ExternalBindingEvidence, ExternalStatus, HumanEnrollment, IssueTicket, MonitorRegistration,
    OperatorCommand, OrgConfiguration, ParentTicketRequest, ProvisionApprovalKey, Revoke,
};
use rtk_identity::{EnrollmentProof, EnrollmentTicket, EnrollmentTicketId};
use rtk_proto::{
    AuthorityEvent, CeremonyConfirmation, ControllerKeyId, DeviceCertificate, Proposal,
    RoleBinding, Signed,
};
use rtk_types::{DurationMs, HasOutcome, Outcome, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

pub(super) const MAX_FRAME: usize = rtk_ipc::MAX_FRAME_SIZE;
const MAX_SECRET: usize = 4096;

/// The private bytes of one frame.
pub type Secret = Zeroizing<Vec<u8>>;

/// Every operation the service serves. Authority comes from the signatures inside each request,
/// never from the channel that carried it.
#[derive(Serialize, Deserialize)]
pub enum AuthorityRequest {
    Status,
    /// Create the service-held approval key an org-managed agent's controller set needs, bound
    /// to the human operator accountable for it.
    ProvisionApprovalKey(Signed<OperatorCommand<ProvisionApprovalKey>>),
    /// The controller set an org-managed agent's ticket must carry.
    OrgManagedControllers(PrincipalId),
    /// Operator-issued ticket; the reply carries the bearer as its secret.
    IssueTicket(Signed<OperatorCommand<IssueTicket>>),
    /// Parent-issued agent ticket; the reply carries the bearer as its secret.
    IssueParentTicket(Signed<ParentTicketRequest>),
    /// Redeem an agent or org-managed ticket. The request carries the bearer as its secret.
    Enroll {
        ticket: EnrollmentTicketId,
        proof: EnrollmentProof,
        certificate: Option<Signed<DeviceCertificate>>,
    },
    /// Redeem a human's first-device invitation. The request carries the bearer as its secret.
    EnrollHuman {
        proof: EnrollmentProof,
        enrollment: Box<Signed<HumanEnrollment>>,
        confirmation: Signed<CeremonyConfirmation>,
    },
    /// Start a headless device-code enrollment; the reply carries the bearer as its secret.
    BeginDeviceCode(PrincipalId),
    /// The headless device proves its key. The request carries the bearer as its secret.
    ProveDeviceCode {
        ticket: EnrollmentTicketId,
        proof: EnrollmentProof,
    },
    /// A human's device selects the code it was shown and the plan it approves.
    DeviceCodeProposal(Signed<CodeSelection>),
    /// Without a confirmation from a separate device this answers `ceremony-required`.
    ApproveDeviceCode {
        ticket: EnrollmentTicketId,
        confirmation: Option<Signed<CeremonyConfirmation>>,
        certificate: Option<Signed<DeviceCertificate>>,
    },
    PollDeviceCode(Signed<DeviceCodePoll>),
    Revoke(Signed<OperatorCommand<Revoke>>),
    /// A configured broker reads authority events and public notifications from a cursor.
    Feed(Signed<AuthorityFeedRequest>),
    Lookup(rtk_kt::LookupIdentifier),
    /// The latest signed KT checkpoint, for witnesses and monitors.
    Checkpoint,
    /// The proof that the log is an append-only extension of `head`.
    Consistency(rtk_kt::LogHead),
    /// Register a principal's external-key binding with the status monitor.
    MonitorBinding {
        command: Signed<OperatorCommand<MonitorRegistration>>,
        evidence: Box<ExternalBindingEvidence>,
    },
    ExternalStatus {
        principal: PrincipalId,
        key: ControllerKeyId,
    },
    KeyBindings(PrincipalId),
    Opaque(OpaqueOperation),
}

#[derive(Serialize, Deserialize)]
pub enum AuthorityResponse {
    Status {
        configuration: Box<Signed<OrgConfiguration>>,
        head: rtk_store::JournalHead,
        /// Only authenticated cursor reads are served after an unproven restore.
        fail_closed: bool,
        /// Whether the authority journal qualifies as independent of the primary (§19).
        independent: bool,
    },
    ApprovalKey(rtk_crypto::VerifyingKey),
    Controllers(Box<rtk_proto::ControllerSet>),
    Ticket(Box<EnrollmentTicket>),
    DeviceCode {
        ticket: Box<EnrollmentTicket>,
        /// Shown to the enrolling user only, never stored.
        user_code: String,
    },
    Enrolled(Box<EnrollmentResult>),
    DeviceCodeResult(Option<Box<EnrollmentResult>>),
    Proposal(Box<Proposal>),
    Revoked(Box<AuthorityEvent>),
    Feed(Box<AuthorityFeed>),
    Lookup(Box<rtk_kt::LookupResult>),
    Checkpoint(Option<Box<rtk_kt::CheckpointNote>>),
    Consistency(Vec<u8>),
    ExternalStatus(Box<ExternalStatus>),
    KeyBindings(Vec<(RoleBinding, bool, Option<Timestamp>)>),
    OpaqueMessage {
        login: Option<super::opaque::OpaqueLoginId>,
        response: Vec<u8>,
        label: String,
    },
    OpaqueAccess {
        principal: PrincipalId,
        purpose: rtk_authority::OpaquePurpose,
        encrypted_backup: Option<Vec<u8>>,
        expiry: Timestamp,
        label: String,
    },
    Done,
}

#[derive(Serialize, Deserialize)]
pub(super) enum Reply {
    Completed(AuthorityResponse),
    Refused(AuthorityFailure),
}

/// A refusal with the metadata a caller needs to act on it.
#[derive(Debug, Serialize, Deserialize, thiserror::Error)]
#[error("{outcome}")]
pub struct AuthorityFailure {
    pub outcome: Outcome,
    /// Rate-limit and capacity refusals say when to retry.
    pub retry_after: Option<DurationMs>,
    /// A `ceremony-required` refusal names the proposal a separate device must confirm.
    pub proposal: Option<ProposalId>,
}
impl HasOutcome for AuthorityFailure {
    fn outcome(&self) -> Outcome {
        self.outcome.clone()
    }
}
impl From<Error> for AuthorityFailure {
    fn from(error: Error) -> Self {
        Self::of(error.outcome())
    }
}
impl From<rtk_authority::Error> for AuthorityFailure {
    fn from(error: rtk_authority::Error) -> Self {
        Self {
            retry_after: error.retry_after(),
            proposal: match &error {
                rtk_authority::Error::CeremonyRequired { proposal } => Some(*proposal),
                _ => None,
            },
            outcome: error.outcome(),
        }
    }
}
impl AuthorityFailure {
    pub(super) fn of(outcome: Outcome) -> Self {
        Self {
            outcome,
            retry_after: None,
            proposal: None,
        }
    }
}

fn bounds(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "authority frame")
}

pub(super) fn frame<T: Serialize>(value: &T, secret: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    match secret {
        None => bytes.push(0),
        Some(secret) if secret.len() <= MAX_SECRET => {
            bytes.push(1);
            bytes.extend_from_slice(&(secret.len() as u32).to_be_bytes());
            bytes.extend_from_slice(secret);
        }
        Some(_) => return Err(Error::malformed("authority private payload")),
    }
    bytes.extend_from_slice(&rtk_codec::to_vec(value).map_err(bounds)?);
    if bytes.len() > MAX_FRAME {
        return Err(Error::refused(Outcome::Overloaded, "authority frame size"));
    }
    Ok(bytes)
}

pub(super) fn unframe<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<(T, Option<Secret>)> {
    let (offset, secret) = match bytes.split_first() {
        Some((0, _)) => (1, None),
        Some((1, rest)) if rest.len() >= 4 => {
            let length = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            let secret = rest
                .get(4..4 + length)
                .filter(|_| length <= MAX_SECRET)
                .ok_or_else(|| Error::malformed("authority private payload"))?;
            (5 + length, Some(Zeroizing::new(secret.to_vec())))
        }
        _ => return Err(Error::malformed("authority frame prefix")),
    };
    let value = rtk_codec::from_slice_with_limits(
        &bytes[offset..],
        rtk_codec::Limits {
            max_size: MAX_FRAME,
            max_depth: 48,
            max_seq_len: 65_536,
        },
    )
    .map_err(bounds)?;
    Ok((value, secret))
}

/// The service's reply as a caller reads it: the response with its secret, or the refusal.
pub fn decode_reply(
    bytes: &[u8],
) -> std::result::Result<(AuthorityResponse, Option<Secret>), AuthorityFailure> {
    match unframe::<Reply>(bytes)? {
        (Reply::Completed(response), secret) => Ok((response, secret)),
        (Reply::Refused(failure), _) => Err(failure),
    }
}

/// Call the daemon's authority service over its local API. The daemon authenticates `token` and
/// the socket's owner before it reads the body (PRD §4.9).
pub async fn call_local_authority(
    socket: &std::path::Path,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    request: &AuthorityRequest,
    secret: Option<&[u8]>,
) -> std::result::Result<(AuthorityResponse, Option<Secret>), AuthorityFailure> {
    let frame = frame(request, secret)?;
    let (status, binary, body) = crate::api::local_post(
        socket,
        uid,
        token,
        "/v1/authority",
        "application/octet-stream",
        frame.to_vec(),
        MAX_FRAME,
    )
    .await?;
    if binary {
        return decode_reply(&body);
    }
    if !status.is_success() {
        return Err(AuthorityFailure::of(Outcome::PolicyDenied));
    }
    // The daemon refused before the role saw the request.
    let outcome = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| serde_json::from_value(value.get("outcome")?.clone()).ok())
        .ok_or_else(|| Error::malformed("authority API reply"))?;
    Err(AuthorityFailure::of(outcome))
}
