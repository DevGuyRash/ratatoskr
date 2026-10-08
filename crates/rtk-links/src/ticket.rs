//! Bearer ticket redemption binds a fresh device proof before admission. The token is in
//! the fragment, never the path; the broker stores only its hash and a pending device.
use crate::{
    LinkVerb, Result,
    admission::{AdmissionContext, VerifiedCeremony, not_admitted, require_ceremony},
    machine::{Declaration, JoinTarget},
};
use rtk_crypto::{KeyClass, Rng, SigningKey, StatementClass, sha256};
use rtk_identity::{AdmissionRequest, MembershipLock, VerifiedJoinConsent};
use rtk_proto::{CeremonyClass, KeyPackageRef, Signed, Statement};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub struct TicketCredential(Zeroizing<[u8; 16]>);
/// A reserved ticket's ciphertext may be opened locally while approval is pending. This
/// response is not an admission or a Welcome, and a different device cannot claim it.
pub struct PendingTicket {
    pub redemption: Redemption,
    pub ciphertext: Vec<u8>,
}
impl TicketCredential {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut b = Zeroizing::new([0; 16]);
        rng.fill_bytes(b.as_mut());
        Self(b)
    }
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() != 22 {
            return Err(not_admitted());
        }
        let bytes = Zeroizing::new(
            data_encoding::BASE64URL_NOPAD
                .decode(text.as_bytes())
                .map_err(|_| not_admitted())?,
        );
        let array = bytes.as_slice().try_into().map_err(|_| not_admitted())?;
        Ok(Self(Zeroizing::new(array)))
    }
    pub fn expose_for_fragment(&self) -> Zeroizing<String> {
        Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(self.0.as_ref()))
    }
    pub(crate) fn hash(&self) -> [u8; 32] {
        sha256(self.0.as_ref())
    }
    pub(crate) fn matches(&self, hash: &[u8; 32]) -> bool {
        bool::from(self.hash().ct_eq(hash))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redemption {
    pub link: LinkId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub public_key: rtk_crypto::VerifyingKey,
    pub key_package: Option<KeyPackageRef>,
}
impl Statement for Redemption {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.redeem/1", KeyClass::Device)
    }
}
impl Redemption {
    pub fn sign(
        link: LinkId,
        principal: PrincipalId,
        device: DeviceId,
        key_package: Option<KeyPackageRef>,
        fresh_key: &SigningKey,
    ) -> Result<Signed<Self>> {
        Ok(Signed::sign(
            Self {
                link,
                principal,
                device,
                public_key: fresh_key.verifying_key(),
                key_package,
            },
            fresh_key,
        )?)
    }
    pub fn verify(signed: &Signed<Self>) -> Result<&Self> {
        signed
            .verify(&signed.statement.public_key)
            .map_err(|_| not_admitted())
    }
    pub fn context(&self, declaration: &Declaration) -> AdmissionContext {
        AdmissionContext::Ticket {
            link: self.link,
            space: target_space(declaration),
            key: self.public_key.to_bytes(),
            key_package: self.key_package,
        }
    }
}
pub fn target_space(d: &Declaration) -> SpaceId {
    match d.join_target {
        Some(JoinTarget::Projection { space, .. }) => space,
        _ => d.space,
    }
}
pub struct TicketGrant {
    pub(crate) redemption: Redemption,
    pub(crate) expiry: Timestamp,
    pub(crate) declaration_digest: [u8; 32],
    consent: Option<VerifiedJoinConsent>,
    pub host_satisfiable_admission: bool,
    pub probationary: bool,
    pub space: SpaceId,
    threads: std::collections::BTreeSet<ThreadId>,
}
impl TicketGrant {
    pub fn consent(&self) -> Option<&VerifiedJoinConsent> {
        self.consent.as_ref()
    }
    pub fn permits_send(&self, thread: ThreadId) -> bool {
        self.threads.contains(&thread)
    }
    pub fn guest_rights(&self) -> std::collections::BTreeSet<rtk_policy::Right> {
        rtk_policy::guest_rights()
    }
}

/// Run after certificate/KT retrieval, under current policy. Projection manifest verification
/// is supplied as its authenticated digest by the SDK projection owner; no thread is treated
/// as its own MLS boundary.
pub fn approve_join(
    d: &Declaration,
    redemption: &Redemption,
    request: &AdmissionRequest,
    ceremony: Option<&VerifiedCeremony>,
    verified_projection: Option<[u8; 32]>,
    now: Timestamp,
) -> Result<TicketGrant> {
    if d.verb != LinkVerb::JoinGuest
        || redemption.link != d.link
        || now >= d.expiry
        || request.space != target_space(d)
        || request.certificate.statement.principal != redemption.principal
        || request.certificate.statement.device != redemption.device
        || request.certificate.statement.device_key != redemption.public_key
        || Some(request.key_package_ref) != redemption.key_package
        || !matches!(request.lock, MembershipLock::None)
        || request.committer.statement.right != rtk_identity::AdmissionRight::Invite
    {
        return Err(not_admitted());
    }
    if let Some(JoinTarget::Projection {
        manifest_digest, ..
    }) = d.join_target
        && verified_projection != Some(manifest_digest)
    {
        return Err(not_admitted());
    }
    if d.approve_on_redeem || request.label == ConfidentialityLabel::HostConfidential {
        require_ceremony(
            ceremony,
            &redemption.context(d),
            CeremonyClass::ApproveOnRedeem,
            request.committer.statement.committer_principal,
            now,
        )?;
    }
    rtk_identity::validate_add_commit(request, now)?;
    let consent = request.join_consent.clone().ok_or_else(not_admitted)?;
    Ok(TicketGrant {
        redemption: redemption.clone(),
        expiry: d.expiry.min(consent.expiry()),
        declaration_digest: rtk_proto::tagged_digest("ratatoskr.link.grant/1", d)?,
        consent: Some(consent),
        host_satisfiable_admission: !d.approve_on_redeem,
        probationary: false,
        space: target_space(d),
        threads: d.guest_threads.clone(),
    })
}
/// Enrollment's device-code result comes from the identity authority. Human devices always
/// need it; org-managed agents need it when required by the org's current policy.
pub struct EnrollmentApproval {
    /// Validated identity-authority result, bound to this specific device and org.
    pub claim: rtk_identity::EnrollmentClaim,
    /// Additional org-policy floor. HumanFirstDevice and DeviceCode always require
    /// approval, even when this flag is false.
    pub device_code_required: bool,
    pub device_code_approved: bool,
    pub approver: PrincipalId,
    pub authorized: bool,
}
pub fn approve_enrollment(
    d: &Declaration,
    redemption: &Redemption,
    approval: &EnrollmentApproval,
    ceremony: Option<&VerifiedCeremony>,
    now: Timestamp,
) -> Result<TicketGrant> {
    let needs_code = approval.device_code_required
        || matches!(
            approval.claim.mode,
            rtk_identity::EnrollmentMode::HumanFirstDevice
                | rtk_identity::EnrollmentMode::DeviceCode
        );
    if d.verb != LinkVerb::Enroll
        || redemption.link != d.link
        || now >= d.expiry
        || Some(approval.claim.org) != d.enrollment_org
        || approval.claim.device != redemption.device
        || approval.claim.device_key != redemption.public_key
        || approval
            .claim
            .principal
            .is_some_and(|p| p != redemption.principal)
        || !approval.authorized
        || (needs_code && !approval.device_code_approved)
    {
        return Err(not_admitted());
    }
    if d.approve_on_redeem {
        require_ceremony(
            ceremony,
            &redemption.context(d),
            CeremonyClass::ApproveOnRedeem,
            approval.approver,
            now,
        )?;
    }
    Ok(TicketGrant {
        redemption: redemption.clone(),
        expiry: d.expiry,
        declaration_digest: rtk_proto::tagged_digest("ratatoskr.link.grant/1", d)?,
        consent: None,
        host_satisfiable_admission: !d.approve_on_redeem,
        probationary: true,
        space: d.space,
        threads: Default::default(),
    })
}
pub enum CommitValidation {
    Accepted(rtk_identity::AdmissionAccepted),
    Contradicted,
}
pub fn validate_join_commit(request: &AdmissionRequest, now: Timestamp) -> CommitValidation {
    match rtk_identity::validate_add_commit(request, now) {
        Ok(accepted) => CommitValidation::Accepted(accepted),
        Err(_) => CommitValidation::Contradicted,
    }
}
