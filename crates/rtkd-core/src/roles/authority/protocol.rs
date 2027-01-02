//! The authority service's request and reply (PRD §4.2, §4.11; spec 02).
//!
//! A frame is `0 ‖ RCE(value)` or `1 ‖ n:u32 ‖ n secret bytes ‖ RCE(value)`. The secret — an
//! enrollment bearer, an OPAQUE upload or finalization, a web-session credential — never enters a
//! typed value, so nothing that derives `Debug` or is logged can hold it, and every buffer this
//! code allocates to carry it zeroizes on drop. The buffers of the transports under it (hyper's
//! on the local API, the kernel's on the sockets) are not this code's to wipe.
use super::opaque::OpaqueOperation;
use crate::{Error, Result};
use rtk_authority::{
    AuthorityFeed, AuthorityFeedRequest, CodeSelection, DeviceCodePoll, EnrollmentResult,
    ExternalBindingEvidence, ExternalStatus, HumanEnrollment, IssueTicket, MonitorRegistration,
    OperatorCommand, OrgConfiguration, ParentTicketRequest, ProvisionApprovalKey, Revoke,
};
use rtk_identity::{EnrollmentProof, EnrollmentTicket, EnrollmentTicketId};
use rtk_proto::{
    AuthorityEvent, CeremonyConfirmation, ControllerKeyId, DeviceCertificate, Proposal, Signed,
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
    /// A member reporting a stopped space to the operator (§7.7).
    Contradiction(Box<Signed<rtk_sdk::ContradictionNotice>>),
    Status,
    /// Create the service-held approval key an org-managed agent's controller set needs, bound
    /// to the human operator accountable for it.
    ProvisionApprovalKey(Signed<OperatorCommand<ProvisionApprovalKey>>),
    /// The controller set an org-managed agent's ticket must carry.
    OrgManagedControllers(PrincipalId),
    /// Operator-issued ticket; the reply carries the bearer as its secret.
    IssueTicket(Signed<OperatorCommand<IssueTicket>>),
    InviteHuman(Signed<OperatorCommand<IssueTicket>>),
    Members(Signed<OperatorCommand<rtk_authority::MemberQuery>>),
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
    /// A principal's first device names the recovery signer it made (§4.6).
    BindRecoverySigner(Signed<rtk_identity::RecoveryBinding>),
    Revoke(Signed<OperatorCommand<Revoke>>),
    EndProbation(Signed<OperatorCommand<rtk_authority::EndProbation>>),
    Tickets(Signed<OperatorCommand<rtk_authority::TicketAction>>),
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
    /// Anyone may submit an OpenPGP revocation for a bound key. A valid one revokes the binding
    /// with no further authorization, or, for a binding already revoked, adds the compromise
    /// point it states when KT lacks it or holds a later one; any other document has no effect.
    SubmitExternalRevocation {
        principal: PrincipalId,
        key: ControllerKeyId,
        #[serde(with = "serde_bytes")]
        document: Vec<u8>,
    },
    KeyBindings(PrincipalId),
    Opaque(OpaqueOperation),
    /// Read both views against the same supervised authority instance (§4.11).
    MonitoredKeys {
        authority: Box<rtk_identity::IdentityAuthorityKeyCertificate>,
        principal: PrincipalId,
        key: Option<ControllerKeyId>,
    },
    ManageHandle(Signed<OperatorCommand<rtk_authority::HandleAction>>),
    RequestHandle {
        request: rtk_authority::ControllerHandleRequest,
        signatures: Vec<(rtk_crypto::VerifyingKey, rtk_crypto::Signature)>,
    },
    PublishForward {
        request: rtk_authority::ForwardRequest,
        signatures: Vec<(rtk_crypto::VerifyingKey, rtk_crypto::Signature)>,
    },
    ResolveHandle(Signed<rtk_authority::HandleLookup>),
    Reidentify(Box<Signed<OperatorCommand<rtk_authority::Reidentification>>>),
    ReissueNotice(PrincipalId),
    VetoReissue(Signed<rtk_authority::ReissueVeto>),
    VetoReissueByRecovery(Signed<rtk_authority::RecoveryReissueVeto>),
    FinalizeReissue(PrincipalId),
    ReviewManifest {
        command: Box<Signed<OperatorCommand<rtk_authority::ReviewedManifest>>>,
        confirmation: Signed<CeremonyConfirmation>,
        authorship: Box<Signed<rtk_authority::ManifestAuthorship>>,
    },
    ManifestReview(PrincipalId),
    Cosign(Box<rtk_authority::CosignRequest>),
    Verifier(Box<super::VerifierRequest>),
}

#[derive(Serialize, Deserialize)]
pub enum AuthorityResponse {
    /// The identity a recovered device takes on (§4.6), and for the broker what KT says of its
    /// principal now. Wherever a KT entry leaves this authority, `recoveries` announces every
    /// recovery that admitted one of its devices: the broker lists none of those without it.
    Recovered {
        approval: Box<rtk_identity::LinkApproval>,
        authority: Box<rtk_identity::IdentityAuthorityKeyCertificate>,
        entry: Box<rtk_kt::KtEntry>,
        recoveries: Vec<rtk_identity::IdentityRecord>,
    },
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
    AgentTicket(
        Box<std::result::Result<rtk_identity::TicketGrant, rtk_identity::AgentTicketRefusal>>,
    ),
    Ticket(Box<EnrollmentTicket>),
    OpenTickets(rtk_identity::OpenTickets),
    HumanInvitation(Box<EnrollmentTicket>, rtk_crypto::X25519Public),
    Members(rtk_authority::MemberPage),
    DeviceCode {
        ticket: Box<EnrollmentTicket>,
        /// Shown to the enrolling user only, never stored.
        user_code: String,
    },
    Enrolled(Box<EnrollmentResult>),
    DeviceCodeResult(Option<Box<EnrollmentResult>>),
    DeviceCodeAdmission {
        status: Option<Box<Signed<rtk_identity::PrincipalStatus>>>,
        result: Box<EnrollmentResult>,
        authority: Box<rtk_identity::IdentityAuthorityKeyCertificate>,
        proof: Box<rtk_sdk::KtProof>,
        recoveries: Vec<rtk_identity::IdentityRecord>,
    },
    /// For the broker: an enrolled device's principal as KT names it, certified by `authority`.
    Listing {
        authority: Box<rtk_identity::IdentityAuthorityKeyCertificate>,
        entry: Box<rtk_kt::KtEntry>,
        recoveries: Vec<rtk_identity::IdentityRecord>,
    },
    /// The org's declaration of an enrolled device, and its principal's KT entry.
    MemberDeclared {
        posture: Box<Signed<rtk_sdk::MemberPosture>>,
        entry: Box<rtk_kt::KtEntry>,
        recoveries: Vec<rtk_identity::IdentityRecord>,
    },
    /// A principal's credential as it stands, renewed if that was due, one of its devices and its
    /// KT entry (§4.1).
    Certified {
        renewal: Box<rtk_identity::CredentialRenewal>,
        device: rtk_types::DeviceId,
        entry: Box<rtk_kt::KtEntry>,
        recoveries: Vec<rtk_identity::IdentityRecord>,
    },
    ProbationEnded(Box<Signed<rtk_identity::PrincipalStatus>>),
    /// For the broker: how far a principal's journal was read here, and what follows from it.
    Followed {
        through: u64,
        /// The latest word on its probation (§13.3).
        status: Option<Box<Signed<rtk_identity::PrincipalStatus>>>,
        news: Option<Box<super::enrollment::JournalNews>>,
    },
    /// For the broker: the answer rests on the journal of this principal, which was not read here to
    /// its present end.
    Unread(PrincipalId),
    /// For the broker: whom this authority revoked, and where to go on asking.
    RevokedSince {
        next: u64,
        principals: Vec<PrincipalId>,
    },
    Proposal(Box<Proposal>),
    Revoked(Box<AuthorityEvent>),
    Feed(Box<AuthorityFeed>),
    Lookup(Box<rtk_kt::LookupResult>),
    Checkpoint(Option<Box<rtk_kt::CheckpointNote>>),
    Consistency(#[serde(with = "serde_bytes")] Vec<u8>),
    ExternalStatus(Box<ExternalStatus>),
    KeyBindings(Vec<rtk_authority::MonitoredBinding>),
    BackupStatus(rtk_authority::BackupStatus),
    BackupPart {
        principal: PrincipalId,
        total: u32,
        digest: [u8; 32],
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    OpaqueMessage {
        login: Option<super::opaque::OpaqueLoginId>,
        #[serde(with = "serde_bytes")]
        response: Vec<u8>,
        label: String,
    },
    OpaqueAccess {
        principal: PrincipalId,
        purpose: rtk_authority::OpaquePurpose,
        #[serde(with = "serde_bytes")]
        encrypted_backup: Option<Vec<u8>>,
        expiry: Timestamp,
        label: String,
    },
    /// The bridge supplies only the signed-in recipient's saved opt-ins (§17.6).
    NotificationPreferences {
        registration: rtk_types::RegistrationId,
        mentions: bool,
        replies: bool,
        sender_alias: bool,
        cadence: rtk_api::dto::DigestCadence,
    },
    Done,
    MonitoredKeys {
        bindings: Vec<rtk_authority::MonitoredBinding>,
        status: Option<Box<ExternalStatus>>,
    },
    Handle(Option<rtk_authority::HandleEvent>),
    Resolution(rtk_authority::Resolution),
    Reidentified {
        ticket: Box<EnrollmentTicket>,
        notice: rtk_authority::ReissueNotice,
    },
    ReissueNotice(Option<rtk_authority::ReissueNotice>),
    ManifestReview(Box<Signed<rtk_authority::ManifestReview>>),
    Reissued(Box<Signed<rtk_proto::ConsentReissue>>),
    Cosigned(Box<rtk_proto::SignedControllerStatement>),
    Verifier(Box<super::VerifierResponse>),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_limit: Option<rtk_identity::history::HistoryLimit>,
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
            history_limit: match &error {
                rtk_authority::Error::HistoryFull(limit) => Some(*limit),
                _ => None,
            },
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
            history_limit: None,
            retry_after: None,
            proposal: None,
        }
    }
}

fn bounds(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "authority frame")
}

pub(super) fn frame<T: Serialize>(value: &T, secret: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
    let encoded = rtk_codec::to_vec(value).map_err(bounds)?;
    let secret = match secret {
        Some(secret) if secret.len() > MAX_SECRET => {
            return Err(Error::malformed("authority private payload"));
        }
        secret => secret,
    };
    let size = 1 + secret.map_or(0, |secret| 4 + secret.len()) + encoded.len();
    if size > MAX_FRAME {
        return Err(Error::refused(Outcome::Overloaded, "authority frame size"));
    }
    // One allocation of the final size, so no earlier copy of the secret is left behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    match secret {
        None => bytes.push(0),
        Some(secret) => {
            bytes.push(1);
            bytes.extend_from_slice(&(secret.len() as u32).to_be_bytes());
            bytes.extend_from_slice(secret);
        }
    }
    bytes.extend_from_slice(&encoded);
    Ok(bytes)
}

/// The answer to one request. A reply too large for a frame is that request's refusal; it never
/// ends the role.
pub(super) fn reply_frame(reply: &Reply, secret: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
    frame(reply, secret)
        .or_else(|error| frame(&Reply::Refused(AuthorityFailure::from(error)), None))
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
pub(super) fn decode_reply(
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
        frame,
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

#[cfg(test)]
mod tests {
    //! The frame parser faces any local caller that holds a valid token: it must refuse, never
    //! panic, and accept only the canonical encoding.
    use super::*;
    use proptest::prelude::*;
    use rtk_crypto::SigningKey;

    #[test]
    fn a_backup_part_travels_in_one_frame_in_both_directions() {
        use rtk_authority::{
            BACKUP_PART, OPAQUE_HOST_PATH, OpaquePurpose, OpaqueRegistrationUpload,
        };
        use rtk_crypto::{KeyClass, SeededRng};
        use rtk_types::DeviceId;
        let key = SigningKey::generate(&mut SeededRng::from_u64(1), KeyClass::Device);
        let principal = PrincipalId::from_bytes([1; 16]);
        let backup = vec![0xA5; BACKUP_PART];
        // The worst case: the largest backup beside the largest private upload.
        let secret = vec![1; MAX_SECRET];
        let upload = Signed::sign(
            OpaqueRegistrationUpload {
                previous: 0,
                purpose: OpaquePurpose::BackupRetrieval,
                principal,
                device: DeviceId::from_bytes([2; 16]),
                record_digest: [7; 32],
                backup_digest: Some([8; 32]),
                nonce: [9; 16],
                expiry: Timestamp::from_millis(u64::MAX / 2),
            },
            &key,
        )
        .unwrap();
        let request = AuthorityRequest::Opaque(OpaqueOperation::Upload {
            authorization: upload,
            encrypted_backup: Some(backup.clone()),
        });
        let bytes = frame(&request, Some(&secret)).unwrap();
        let (
            AuthorityRequest::Opaque(OpaqueOperation::Upload {
                encrypted_backup, ..
            }),
            Some(read),
        ) = unframe::<AuthorityRequest>(&bytes).unwrap()
        else {
            panic!("an upload")
        };
        assert_eq!(
            (encrypted_backup.as_ref(), read.as_slice()),
            (Some(&backup), secret.as_slice())
        );
        let reply = Reply::Completed(AuthorityResponse::OpaqueAccess {
            principal,
            purpose: OpaquePurpose::BackupRetrieval,
            encrypted_backup: Some(backup.clone()),
            expiry: Timestamp::from_millis(u64::MAX / 2),
            label: OPAQUE_HOST_PATH.into(),
        });
        let bytes = reply_frame(&reply, Some(&secret)).unwrap();
        let Ok((
            AuthorityResponse::OpaqueAccess {
                encrypted_backup, ..
            },
            _,
        )) = decode_reply(&bytes)
        else {
            panic!("the backup comes back whole")
        };
        assert_eq!(encrypted_backup, Some(backup));
    }

    #[test]
    fn a_reply_too_large_for_a_frame_becomes_a_refusal() {
        let reply = Reply::Completed(AuthorityResponse::OpaqueMessage {
            login: None,
            response: vec![0; MAX_FRAME],
            label: String::new(),
        });
        let bytes = reply_frame(&reply, None).unwrap();
        assert!(bytes.len() < 256);
        let Err(refusal) = decode_reply(&bytes) else {
            panic!("a refusal")
        };
        assert_eq!(refusal.outcome(), Outcome::Overloaded);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            ..ProptestConfig::default()
        })]
        #[test]
        fn arbitrary_bytes_are_refused_or_canonical(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
            if let Ok((request, secret)) = unframe::<AuthorityRequest>(&bytes) {
                let again = frame(&request, secret.as_deref().map(|secret| secret.as_slice())).unwrap();
                prop_assert_eq!(again.as_slice(), bytes.as_slice());
            }
        }
        #[test]
        fn a_valid_frame_survives_only_whole(
            secret in prop::option::of(prop::collection::vec(any::<u8>(), 0..64)),
            cut in any::<usize>(),
            extra in 1usize..8,
        ) {
            let bytes = frame(&AuthorityRequest::Status, secret.as_deref()).unwrap();
            let (_, read) = unframe::<AuthorityRequest>(&bytes).unwrap();
            prop_assert_eq!(read.as_deref().map(|s| s.to_vec()), secret);
            prop_assert!(unframe::<AuthorityRequest>(&bytes[..cut % bytes.len()]).is_err());
            let mut longer = bytes.to_vec();
            longer.extend(std::iter::repeat_n(0, extra));
            prop_assert!(unframe::<AuthorityRequest>(&longer).is_err());
        }
        #[test]
        fn a_secret_longer_than_its_bound_is_never_framed_or_read(extra in 1usize..64) {
            prop_assert!(frame(&AuthorityRequest::Status, Some(&vec![0; MAX_SECRET + extra])).is_err());
            let mut hostile = vec![1];
            hostile.extend_from_slice(&((MAX_SECRET + extra) as u32).to_be_bytes());
            hostile.extend(std::iter::repeat_n(0, MAX_SECRET + extra));
            prop_assert!(unframe::<AuthorityRequest>(&hostile).is_err());
        }
    }
}
