//! Short-lived, single-use enrollment tickets and proof-of-possession decisions.

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    ControllerSet, DeviceCertificate, KeyMaterial, Proposal, Signed, Statement, rendered_digest,
};
use rtk_types::{DeviceId, DurationMs, OrgId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::DeviceSet;
use crate::error::IdentityError;
use crate::recovery::{RecoveryCode, RecoverySignerId};

/// The domain-separated class for a locally generated enrollment proof.
pub const ENROLLMENT_PROOF: StatementClass =
    StatementClass::new("ratatoskr.identity.enrollment-proof", KeyClass::Device);

/// Who issued an enrollment ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TicketIssuer {
    /// An operator or identity authority for an organization.
    Org(OrgId),
    /// A parent principal.
    Principal(PrincipalId),
}

/// Enrollment flow used to produce the ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EnrollmentMode {
    /// An operator/parent issued agent ticket.
    AgentTicket,
    /// A trusted device approved a headless device code.
    DeviceCode,
    /// The organization's enrollment service admitted the device.
    OrgManaged,
    /// A human's first device.
    HumanFirstDevice,
    /// Local `rtk up` against an embedded broker.
    LocalUp,
}

/// A non-secret presentation of a ticket's public metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EnrollmentTicketId(pub [u8; 16]);

impl EnrollmentTicketId {
    /// Wraps the random ticket bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

/// A non-secret presentation of a ticket's public metadata.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentTicket {
    /// Stable ticket identifier.
    pub id: EnrollmentTicketId,
    /// Issuer.
    pub issuer: TicketIssuer,
    /// Target organization, if constrained.
    pub org: OrgId,
    /// Principal to add a device to, if constrained.
    pub principal: Option<PrincipalId>,
    /// Ticket mode.
    pub mode: EnrollmentMode,
    /// Issue time.
    pub issued_at: Timestamp,
    /// Expiry time.
    pub expiry: Timestamp,
    token_digest: [u8; 32],
    used: bool,
}

/// The bearer part of an enrollment ticket.  It intentionally has no `Debug`, `Display`, or
/// serialization implementation: callers may only pass it to proof/redeem methods.
pub struct EnrollmentToken(Zeroizing<Vec<u8>>);

impl EnrollmentToken {
    fn digest(&self) -> [u8; 32] {
        rtk_crypto::sha256(&self.0)
    }

    /// Take the bearer bytes a [`TicketGrant`] or [`TicketClaim`] carried.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() != 32 {
            return Err(IdentityError::TicketNotUsable);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    /// The bearer bytes, for the separate channel a ticket travels on. Whoever holds them can
    /// redeem the ticket once.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

/// An issued enrollment ticket and its bearer token, as handed to the enrolling party over a
/// channel separate from the broker (§4.2). Deliberately not `Debug`.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketGrant {
    /// The ticket's public metadata.
    pub ticket: EnrollmentTicket,
    /// The bearer token.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
}

/// What the enrolling party carries back to the issuer: the ticket's ID and bearer token and a
/// proof of possession of its locally generated device key (§4.2). Deliberately not `Debug`.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketClaim {
    /// The ticket redeemed.
    pub ticket: EnrollmentTicketId,
    /// The bearer token.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
    /// The proof of possession.
    pub proof: EnrollmentProof,
}

/// The class a new device signs its link offer under, proving possession of its key.
pub const DEVICE_LINK_OFFER: StatementClass =
    StatementClass::new("ratatoskr.identity.device-link-offer", KeyClass::Device);

/// What an existing device shows a new device to start linking it, over a channel that does not
/// pass through the broker: a QR code or a typed string (§4.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkInvitation {
    /// The principal the new device joins.
    pub principal: PrincipalId,
    /// Its org.
    pub org: OrgId,
    /// The device that will approve.
    pub approving_device: DeviceId,
    /// Its current key.
    pub approving_key: VerifyingKey,
    /// Fresh randomness binding this exchange.
    pub nonce: [u8; 32],
    /// When the invitation lapses.
    pub expires: Timestamp,
}

impl LinkInvitation {
    /// The digest a link offer names.
    pub fn digest(&self) -> Result<[u8; 32], IdentityError> {
        rtk_proto::tagged_digest("ratatoskr.identity.link-invitation", self)
            .map_err(|_| IdentityError::Invalid("link invitation"))
    }
}

/// The new device's answer to a [`LinkInvitation`], signed by its locally generated key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkOffer {
    /// The invitation's digest.
    pub invitation: [u8; 32],
    /// The new device.
    pub device: DeviceId,
    /// Its locally generated key.
    pub device_key: VerifyingKey,
    /// Fresh randomness of the new device.
    pub nonce: [u8; 32],
}

impl Statement for LinkOffer {
    fn statement_class(&self) -> StatementClass {
        DEVICE_LINK_OFFER
    }
}

/// The short authenticated string both devices show for the user to compare (§4.3): it binds
/// both keys and both devices' randomness, so a substituted key on either side changes it.
pub fn link_comparison(invitation: &LinkInvitation, offer: &LinkOffer) -> String {
    link_sas(
        &invitation.approving_key,
        &offer.device_key,
        &link_transcript(invitation, offer),
    )
}

/// The transcript a link ceremony's [`DeviceLinkRequest`] carries.
pub fn link_transcript(invitation: &LinkInvitation, offer: &LinkOffer) -> Vec<u8> {
    [invitation.nonce.as_slice(), &offer.nonce].concat()
}

/// A verified link offer: the invitation it answers, still unexpired, and its proof of
/// possession.
pub fn verify_link_offer(
    invitation: &LinkInvitation,
    offer: &Signed<LinkOffer>,
    now: Timestamp,
) -> Result<(), IdentityError> {
    if now >= invitation.expires || offer.statement.invitation != invitation.digest()? {
        return Err(IdentityError::TicketNotUsable);
    }
    offer
        .verify(&offer.statement.device_key)
        .map_err(|_| IdentityError::SignatureInvalid)?;
    Ok(())
}

/// The approving side's completed admission (or a ticket's redemption), carried back to the new
/// device: its certificate and who signed it, the principal's credential, and the principal's
/// public identity facts in the endpoint library's encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkApproval {
    /// The new device's certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The key that signed it.
    pub certificate_signer: VerifyingKey,
    /// The principal's credential.
    pub credential: Signed<rtk_proto::PrincipalCredential>,
    /// The identity-authority certificate that issued the credential.
    pub authority: crate::org::IdentityAuthorityKeyCertificate,
    /// The principal's public facts: device-set chain, recovery binding and removals.
    #[serde(with = "serde_bytes")]
    pub facts: Vec<u8>,
}

/// The value signed by a newly generated device key to prove possession.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentProof {
    /// Ticket identifier.
    pub ticket: EnrollmentTicketId,
    /// Device being enrolled.
    pub device: DeviceId,
    /// Public key generated locally by that device.
    pub device_key: VerifyingKey,
    /// Signature over the proof statement class.
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct EnrollmentProofStatement {
    ticket: EnrollmentTicketId,
    device: DeviceId,
    device_key: VerifyingKey,
}

impl Statement for EnrollmentProofStatement {
    fn statement_class(&self) -> StatementClass {
        ENROLLMENT_PROOF
    }
}

impl EnrollmentProof {
    /// Makes a proof with the locally generated device key.
    pub fn sign(
        ticket: &EnrollmentTicket,
        token: &EnrollmentToken,
        device: DeviceId,
        key: &SigningKey,
    ) -> Result<Self, IdentityError> {
        if token.digest() != ticket.token_digest {
            return Err(IdentityError::TicketNotUsable);
        }
        if key.class() != KeyClass::Device {
            return Err(IdentityError::PolicyDenied);
        }
        let device_key = key.verifying_key();
        let statement = EnrollmentProofStatement {
            ticket: ticket.id,
            device,
            device_key,
        };
        let signature = key
            .sign(ENROLLMENT_PROOF, &statement)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Ok(Self {
            ticket: ticket.id,
            device,
            device_key,
            signature,
        })
    }

    fn verify(&self) -> Result<(), IdentityError> {
        let statement = EnrollmentProofStatement {
            ticket: self.ticket,
            device: self.device,
            device_key: self.device_key,
        };
        self.device_key
            .verify(ENROLLMENT_PROOF, &statement, &self.signature)
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// The result of redeeming a ticket.  The caller still constructs and signs the wire certificate
/// with the identity-authority/admitting-device key; this decision records the checked claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentClaim {
    /// Device identifier and public key proved by the agent.
    pub device: DeviceId,
    /// The proof's key.
    pub device_key: VerifyingKey,
    /// Issuer and mode.
    pub issuer: TicketIssuer,
    /// Target org.
    pub org: OrgId,
    /// Principal, when this is a new device for an existing principal.
    pub principal: Option<PrincipalId>,
    /// Mode.
    pub mode: EnrollmentMode,
}

impl EnrollmentTicket {
    /// Issues a short-lived, single-use ticket using the injected RNG.  The default is 24 hours;
    /// the maximum accepted lifetime is the registered seven-day ticket bound.
    pub fn issue(
        issuer: TicketIssuer,
        org: OrgId,
        principal: Option<PrincipalId>,
        mode: EnrollmentMode,
        now: Timestamp,
        lifetime: DurationMs,
        rng: &mut dyn rtk_crypto::Rng,
    ) -> Result<(Self, EnrollmentToken), IdentityError> {
        rtk_types::defaults::Param::TicketLifetime
            .check(rtk_types::defaults::Value::Duration(lifetime))
            .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::TicketLifetime))?;
        let expiry = now
            .checked_add(lifetime)
            .ok_or(IdentityError::Invalid("ticket expiry"))?;
        let mut id = [0u8; 16];
        rng.fill_bytes(&mut id);
        let mut token = vec![0u8; 32];
        rng.fill_bytes(&mut token);
        let token = EnrollmentToken(Zeroizing::new(token));
        let ticket = EnrollmentTicket {
            id: EnrollmentTicketId::from_bytes(id),
            issuer,
            org,
            principal,
            mode,
            issued_at: now,
            expiry,
            token_digest: token.digest(),
            used: false,
        };
        Ok((ticket, token))
    }

    /// The default C1 ticket lifetime (24 hours).
    pub fn issue_default(
        issuer: TicketIssuer,
        org: OrgId,
        principal: Option<PrincipalId>,
        mode: EnrollmentMode,
        now: Timestamp,
        rng: &mut dyn rtk_crypto::Rng,
    ) -> Result<(Self, EnrollmentToken), IdentityError> {
        Self::issue(
            issuer,
            org,
            principal,
            mode,
            now,
            rtk_types::defaults::TICKET_LIFETIME,
            rng,
        )
    }

    /// Whether this ticket has already been redeemed.
    pub fn is_used(&self) -> bool {
        self.used
    }

    /// Redeems the ticket exactly once and checks expiry and proof of possession before any
    /// credential material is derived.
    pub fn redeem(
        &mut self,
        token: &EnrollmentToken,
        proof: &EnrollmentProof,
        now: Timestamp,
    ) -> Result<EnrollmentClaim, IdentityError> {
        if self.used || now >= self.expiry || token.digest() != self.token_digest {
            return Err(IdentityError::TicketNotUsable);
        }
        if proof.ticket != self.id {
            return Err(IdentityError::SignatureInvalid);
        }
        proof.verify()?;
        self.used = true;
        Ok(EnrollmentClaim {
            device: proof.device,
            device_key: proof.device_key,
            issuer: self.issuer,
            org: self.org,
            principal: self.principal,
            mode: self.mode,
        })
    }

    /// Produces the exact certificate fields an authority/admitting device must sign for an
    /// enrolled device.  It does not sign or publish the certificate.
    pub fn certificate_template(
        &self,
        claim: &EnrollmentClaim,
        principal: PrincipalId,
        client_class: rtk_types::ClientClass,
        custody: rtk_types::KeyCustody,
        issued_at: Timestamp,
        admitting_device: Option<DeviceId>,
    ) -> Result<DeviceCertificate, IdentityError> {
        if claim.org != self.org || self.principal.is_some_and(|expected| expected != principal) {
            return Err(IdentityError::Invalid("enrollment claim"));
        }
        let admitted_by = match self.mode {
            EnrollmentMode::OrgManaged => Admitter::OrgEnrollment(self.org),
            _ => Admitter::Device(admitting_device.ok_or(IdentityError::NotAdmitted)?),
        };
        Ok(DeviceCertificate {
            device: claim.device,
            principal,
            device_key: claim.device_key,
            client_class,
            key_custody: custody,
            admitted_by,
            issued_at,
        })
    }
}

/// The human-first-device ceremony must acknowledge recovery loss and provide a second
/// controller/recovery method before the first credential is considered complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanEnrollmentPlan {
    /// New principal.
    pub principal: PrincipalId,
    /// First device.
    pub first_device: DeviceId,
    /// Working controller key.
    pub working_controller: VerifyingKey,
    /// Offline/recovery controller key in the default two-key set.
    pub recovery_controller: VerifyingKey,
    /// Default controller set created as part of first-device enrollment.
    pub controller_set: ControllerSet,
    /// Public recovery-signer identifier derived locally from the recovery code.
    pub recovery_signer: RecoverySignerId,
}

/// Prepares a human first-device enrollment.  The recovery code is returned separately so it can
/// be shown/printed by a native client and is never sent to an authority.
#[allow(clippy::too_many_arguments)]
pub fn prepare_human_enrollment(
    principal: PrincipalId,
    first_device: DeviceId,
    working_controller: VerifyingKey,
    recovery_controller: VerifyingKey,
    recovery_code: RecoveryCode,
    proposal: &Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
    confirmation_key: &VerifyingKey,
    rendered: &str,
) -> Result<(HumanEnrollmentPlan, RecoveryCode), IdentityError> {
    let confirmed = confirmation
        .verify(confirmation_key)
        .map_err(|_| IdentityError::SignatureInvalid)?;
    if confirmed.proposal != proposal.id
        || proposal.principal != principal
        || proposal.class != CeremonyClass::FirstDeviceEnrollment
        || confirmed.class != proposal.class
        || confirmed.decision != CeremonyDecision::Confirm
        || confirmed.device != first_device
        || confirmed.confirmed_at < proposal.created_at
        || confirmed.confirmed_at >= proposal.expiry
        || rendered_digest(proposal, rendered)
            .map_err(|_| IdentityError::Invalid("ceremony digest"))?
            != confirmed.rendered
        || !matches!(
            confirmed.channel,
            CeremonyChannel::SeparateDevice | CeremonyChannel::HardwareAuthenticator
        )
        || recovery_controller == working_controller
    {
        return Err(IdentityError::CeremonyRequired {
            proposal: proposal.id,
        });
    }
    let controller_set = ControllerSet::new(
        0,
        vec![
            KeyMaterial::Ed25519(working_controller),
            KeyMaterial::Ed25519(recovery_controller),
        ],
        1,
        2,
    )
    .map_err(|_| IdentityError::Invalid("human controller set"))?;
    let recovery_signer = recovery_code.signer_id();
    Ok((
        HumanEnrollmentPlan {
            principal,
            first_device,
            working_controller,
            recovery_controller,
            controller_set,
            recovery_signer,
        },
        recovery_code,
    ))
}

/// A device-linking ceremony over an out-of-band channel (QR/SAS), never through the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLinkRequest {
    /// Existing approving device.
    pub approving_device: DeviceId,
    /// New device.
    pub new_device: DeviceId,
    /// Existing device key.
    pub approving_key: VerifyingKey,
    /// New device key.
    pub new_key: VerifyingKey,
    /// Transcript bytes exchanged over the off-broker channel.
    pub transcript: Vec<u8>,
    /// SAS compared by the user on the new device.
    pub presented_sas: String,
    /// The rendered ceremony proposal.
    pub proposal: Proposal,
    /// Signed confirmation of the exact rendered proposal.
    pub confirmation: Signed<CeremonyConfirmation>,
    /// Exact text shown to the user before confirmation.
    pub rendered: String,
}

/// An unforgeable result that can be supplied to the device-set append path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkApproved {
    /// Existing approving device.
    approving_device: DeviceId,
    /// Newly linked device.
    new_device: DeviceId,
    /// Public key compared in the authenticated linking transcript.
    new_key: VerifyingKey,
}

impl LinkApproved {
    /// Existing approving device.
    pub(crate) fn approving_device(&self) -> DeviceId {
        self.approving_device
    }

    pub(crate) fn new_key(&self) -> VerifyingKey {
        self.new_key
    }

    /// Newly linked device.
    pub(crate) fn new_device(&self) -> DeviceId {
        self.new_device
    }
}

fn link_sas(approving_key: &VerifyingKey, new_key: &VerifyingKey, transcript: &[u8]) -> String {
    let mut input = Vec::with_capacity(64 + transcript.len());
    input.extend_from_slice(b"ratatoskr.device-link.sas\0");
    input.extend_from_slice(&approving_key.to_bytes());
    input.extend_from_slice(&new_key.to_bytes());
    input.extend_from_slice(transcript);
    let digest = rtk_crypto::sha256(&input);
    digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Validates the link ceremony before appending a device-set entry.
pub fn validate_device_link(
    request: &DeviceLinkRequest,
    device_set: &DeviceSet,
) -> Result<LinkApproved, IdentityError> {
    let Some(approving_device) = device_set.device(request.approving_device) else {
        return Err(IdentityError::NotAdmitted);
    };
    if !approving_device.is_active() || approving_device.current_key() != request.approving_key {
        return Err(IdentityError::NotAdmitted);
    }
    let confirmation = request
        .confirmation
        .verify(&request.approving_key)
        .map_err(|_| IdentityError::SignatureInvalid)?;
    if confirmation.proposal != request.proposal.id
        || request.proposal.principal != device_set.principal()
        || request.proposal.class != CeremonyClass::DeviceLinking
        || confirmation.class != request.proposal.class
        || confirmation.decision != CeremonyDecision::Confirm
        || confirmation.device != request.approving_device
        || confirmation.confirmed_at < request.proposal.created_at
        || confirmation.confirmed_at >= request.proposal.expiry
        || !matches!(
            confirmation.channel,
            CeremonyChannel::SeparateDevice | CeremonyChannel::HardwareAuthenticator
        )
        || rendered_digest(&request.proposal, &request.rendered)
            .map_err(|_| IdentityError::Invalid("ceremony digest"))?
            != confirmation.rendered
        || request.presented_sas.is_empty()
        || request.presented_sas
            != link_sas(
                &request.approving_key,
                &request.new_key,
                &request.transcript,
            )
    {
        return Err(IdentityError::NotAdmitted);
    }
    Ok(LinkApproved {
        approving_device: request.approving_device,
        new_device: request.new_device,
        new_key: request.new_key,
    })
}
