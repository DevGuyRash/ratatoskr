//! Bearer ticket redemption binds a fresh device proof before admission. The token is sealed
//! inside the age box, including L2's passphrase layer; the broker stores only its hash.
use crate::{
    LinkVerb, Result,
    admission::{AdmissionContext, VerifiedCeremony, not_admitted, require_ceremony},
    machine::{Declaration, JoinTarget},
};
use rtk_crypto::{KeyClass, Rng, SigningKey, StatementClass, sha256};
use rtk_identity::{
    AdmissionRequest, EndpointAdmissionPolicy, MembershipLock, VerifiedJoinConsent,
};
use rtk_proto::{CeremonyClass, KeyPackageRef, Signed, Statement};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub struct TicketCredential(Zeroizing<[u8; 16]>);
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
    /// Explicit export into a TLS POST body, never a URL, log or shortener request.
    pub fn expose_for_redemption(&self) -> Zeroizing<String> {
        Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(self.0.as_ref()))
    }
    /// What a broker keeps of the credential.
    pub fn hash(&self) -> [u8; 32] {
        sha256(self.0.as_ref())
    }
    pub(crate) fn matches(&self, hash: &[u8; 32]) -> bool {
        bool::from(self.hash().ct_eq(hash))
    }
}
/// A ticket box constructed with the exact same two layers as a view box. A typed constructor
/// prevents a serving row from accidentally putting its admission secret outside L2's factor.
pub struct SealedTicket {
    pub(crate) link: LinkId,
    pub(crate) level: LinkLevel,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) credential_hash: [u8; 32],
}
pub struct OpenedTicket {
    pub credential: TicketCredential,
    pub provenance: Signed<crate::linkbox::Provenance>,
    pub content: Zeroizing<Vec<u8>>,
}
const TICKET_PREFIX: &[u8] = b"rtk-link-ticket/1\n";
/// What follows the credential in a ticket box's plaintext.
pub(crate) fn content_of(plain: &[u8]) -> Option<&[u8]> {
    plain.strip_prefix(TICKET_PREFIX)?.get(16..)
}
/// Run on ComputePool. The credential is generated here and is never exported in the URL.
pub fn seal_box(
    fragment: &crate::urls::Fragment,
    passphrase: Option<(&rtk_crypto::Passphrase, rtk_crypto::Argon2Params)>,
    provenance: crate::linkbox::Provenance,
    content: &[u8],
    signer: &SigningKey,
    rng: &mut dyn Rng,
) -> Result<SealedTicket> {
    if content.len() > crate::linkbox::MAX_BOX_BYTES - 16384 {
        return Err(crate::Error::malformed());
    }
    let credential = TicketCredential::generate(rng);
    let mut plain = Zeroizing::new(TICKET_PREFIX.to_vec());
    plain.extend_from_slice(credential.0.as_ref());
    plain.extend_from_slice(content);
    let ciphertext = crate::linkbox::seal(
        fragment,
        passphrase,
        provenance.clone(),
        &plain,
        signer,
        rng,
    )?;
    Ok(SealedTicket {
        link: provenance.link,
        level: provenance.level,
        ciphertext,
        credential_hash: credential.hash(),
    })
}
/// Open locally after a non-consuming POST fetch. Only decryption of the complete signed
/// container releases the bearer credential needed by LinkStore::reserve_ticket.
pub fn open_box(
    ciphertext: &[u8],
    fragment: &crate::urls::Fragment,
    passphrase: Option<&rtk_crypto::Passphrase>,
    certificate: &rtk_proto::DeviceCertificate,
    expected_link: LinkId,
) -> Result<OpenedTicket> {
    let opened =
        crate::linkbox::open(ciphertext, fragment, passphrase, certificate, expected_link)?;
    OpenedTicket::from_verified(opened)
}
impl OpenedTicket {
    pub fn from_verified(opened: crate::linkbox::OpenedBox) -> Result<Self> {
        let plain = opened
            .content
            .strip_prefix(TICKET_PREFIX)
            .ok_or_else(not_admitted)?;
        let bytes = plain.get(..16).ok_or_else(not_admitted)?;
        let credential = TicketCredential(Zeroizing::new(
            bytes.try_into().map_err(|_| not_admitted())?,
        ));
        Ok(OpenedTicket {
            credential,
            provenance: opened.provenance,
            content: Zeroizing::new(plain[16..].to_vec()),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redemption {
    pub link: LinkId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub public_key: rtk_crypto::VerifyingKey,
    pub key_package: Option<KeyPackageRef>,
    /// By the device's clock, and later than in every redemption of this link it made before. Of
    /// two the later one counts, in whatever order they arrive.
    pub made_at: Timestamp,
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
        made_at: Timestamp,
        fresh_key: &SigningKey,
    ) -> Result<Signed<Self>> {
        Ok(Signed::sign(
            Self {
                link,
                principal,
                device,
                public_key: fresh_key.verifying_key(),
                key_package,
                made_at,
            },
            fresh_key,
        )?)
    }
    pub fn verify(signed: &Signed<Self>) -> Result<&Self> {
        signed
            .verify(&signed.statement.public_key)
            .map_err(|_| not_admitted())
    }
    /// The exchange a redemption opens between its device and the link's creator.
    pub fn exchange(&self) -> Result<RequestId> {
        let digest = rtk_proto::tagged_digest("ratatoskr.link.redemption-exchange/1", self)?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(RequestId::from_bytes(id))
    }
    pub fn context(&self, declaration: &Declaration) -> AdmissionContext {
        AdmissionContext::Ticket {
            link: self.link,
            verb: declaration.verb,
            space: target_space(declaration),
            principal: self.principal,
            device: self.device,
            key: self.public_key.to_bytes(),
            key_package: self.key_package,
        }
    }
}
/// What a redeemer's join-consent names: this redemption of a link declared like this. An Add
/// under the consent is then bound to both (§4.3, §13.8).
pub fn consent_digest(d: &Declaration, redemption: &Redemption) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.link.join-consent/1",
        &(d, redemption),
    )?)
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
    pub(crate) source_space: SpaceId,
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
    redemption: &Signed<Redemption>,
    request: &AdmissionRequest,
    policy: &EndpointAdmissionPolicy,
    ceremony: Option<&VerifiedCeremony>,
    verified_projection: Option<[u8; 32]>,
    now: Timestamp,
) -> Result<TicketGrant> {
    let redemption = Redemption::verify(redemption)?;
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
        || request.committer.statement.committer_principal != d.creator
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
    rtk_identity::validate_add_commit(request, policy, now)?;
    let consent = request.join_consent.clone().ok_or_else(not_admitted)?;
    if consent.consent().redemption != Some(consent_digest(d, redemption)?) {
        return Err(not_admitted());
    }
    Ok(TicketGrant {
        redemption: redemption.clone(),
        expiry: d.expiry.min(consent.expiry()),
        declaration_digest: rtk_proto::tagged_digest("ratatoskr.link.grant/1", d)?,
        source_space: d.space,
        consent: Some(consent),
        host_satisfiable_admission: !d.approve_on_redeem,
        probationary: false,
        space: target_space(d),
        threads: d.guest_threads.clone(),
    })
}
/// The identity authority signs its device-code result for one specific link and device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAuthorization {
    pub link: LinkId,
    pub org: OrgId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub device_key: rtk_crypto::VerifyingKey,
    pub mode: rtk_identity::EnrollmentMode,
    pub device_code_required: bool,
    pub device_code_approved: bool,
    pub approver: PrincipalId,
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
}
impl Statement for EnrollmentAuthorization {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.enrollment/1", KeyClass::IdentityAuthority)
    }
}
pub struct EnrollmentApproval {
    decision: EnrollmentAuthorization,
}
impl EnrollmentApproval {
    pub fn verify(
        signed: &Signed<EnrollmentAuthorization>,
        authority: &rtk_identity::IdentityAuthorityKeyCertificate,
        root: &rtk_identity::OrgRoot,
        now: Timestamp,
    ) -> Result<Self> {
        authority.verify(root, now).map_err(|_| not_admitted())?;
        let d = signed.verify(&authority.key).map_err(|_| not_admitted())?;
        let needs_code = d.device_code_required
            || matches!(
                d.mode,
                rtk_identity::EnrollmentMode::HumanFirstDevice
                    | rtk_identity::EnrollmentMode::DeviceCode
            );
        if d.org != root.org()
            || d.issued_at >= d.expiry
            || d.issued_at > now.saturating_add(crate::machine::MAX_CLOCK_SKEW)
            || now >= d.expiry
            || d.expiry > authority.expiry
            || d.mode == rtk_identity::EnrollmentMode::LocalUp
            || (needs_code && !d.device_code_approved)
        {
            return Err(not_admitted());
        }
        Ok(Self {
            decision: d.clone(),
        })
    }
}
pub fn approve_enrollment(
    d: &Declaration,
    redemption: &Redemption,
    approval: &EnrollmentApproval,
    ceremony: Option<&VerifiedCeremony>,
    now: Timestamp,
) -> Result<TicketGrant> {
    let approval = &approval.decision;
    if d.verb != LinkVerb::Enroll
        || redemption.link != d.link
        || approval.link != d.link
        || now >= d.expiry
        || now >= approval.expiry
        || approval.issued_at > now.saturating_add(crate::machine::MAX_CLOCK_SKEW)
        || Some(approval.org) != d.enrollment_org
        || approval.device != redemption.device
        || approval.device_key != redemption.public_key
        || approval.principal != redemption.principal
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
    enrollment_grant(d, redemption, d.expiry.min(approval.expiry))
}
/// The creator's decision to hand the org's ticket for an agent it manages to the device that
/// redeemed the link. The org's enrollment service is the admitting device (§4.2) and checks the
/// ticket itself, so all the creator answers for is which device gets it.
pub fn approve_handover(
    d: &Declaration,
    redemption: &Redemption,
    ceremony: Option<&VerifiedCeremony>,
    now: Timestamp,
) -> Result<TicketGrant> {
    if d.verb != LinkVerb::Enroll || redemption.link != d.link || now >= d.expiry {
        return Err(not_admitted());
    }
    if d.approve_on_redeem {
        require_ceremony(
            ceremony,
            &redemption.context(d),
            CeremonyClass::ApproveOnRedeem,
            d.creator,
            now,
        )?;
    }
    enrollment_grant(d, redemption, d.expiry)
}
fn enrollment_grant(
    d: &Declaration,
    redemption: &Redemption,
    expiry: Timestamp,
) -> Result<TicketGrant> {
    Ok(TicketGrant {
        redemption: redemption.clone(),
        expiry,
        declaration_digest: rtk_proto::tagged_digest("ratatoskr.link.grant/1", d)?,
        source_space: d.space,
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
pub fn validate_join_commit(
    request: &AdmissionRequest,
    policy: &EndpointAdmissionPolicy,
    now: Timestamp,
) -> CommitValidation {
    match rtk_identity::validate_add_commit(request, policy, now) {
        Ok(accepted) => CommitValidation::Accepted(accepted),
        Err(_) => CommitValidation::Contradicted,
    }
}
