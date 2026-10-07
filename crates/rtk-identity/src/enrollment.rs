//! Short-lived, single-use enrollment tickets and proof-of-possession decisions.

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{Admitter, DeviceCertificate, Statement};
use rtk_types::{DeviceId, DurationMs, OrgId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentTicket {
    /// Stable ticket identifier.
    pub id: [u8; 16],
    /// Issuer.
    pub issuer: TicketIssuer,
    /// Target organization, if constrained.
    pub org: OrgId,
    /// Principal to add a device to, if constrained.
    pub principal: Option<PrincipalId>,
    /// Ticket mode.
    pub mode: EnrollmentMode,
    /// Existing device that must admit a principal-issued device ticket, when applicable.
    pub admitting_device: Option<DeviceId>,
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

impl Clone for EnrollmentToken {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_vec()))
    }
}

impl EnrollmentToken {
    fn digest(&self) -> [u8; 32] {
        rtk_crypto::sha256(&self.0)
    }
}

/// The value signed by a newly generated device key to prove possession.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentProof {
    /// Ticket identifier.
    pub ticket: [u8; 16],
    /// Device being enrolled.
    pub device: DeviceId,
    /// Public key generated locally by that device.
    pub device_key: VerifyingKey,
    /// Signature over the proof statement class.
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct EnrollmentProofStatement {
    ticket: [u8; 16],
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
        if lifetime > DurationMs::from_days(7) {
            return Err(IdentityError::BoundViolated(
                rtk_types::Param::TicketLifetime,
            ));
        }
        let expiry = now
            .checked_add(lifetime)
            .ok_or(IdentityError::Invalid("ticket expiry"))?;
        let mut id = [0u8; 16];
        rng.fill_bytes(&mut id);
        let mut token = vec![0u8; 32];
        rng.fill_bytes(&mut token);
        let token = EnrollmentToken(Zeroizing::new(token));
        let ticket = EnrollmentTicket {
            id,
            issuer,
            org,
            principal,
            mode,
            admitting_device: None,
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

    /// Binds a principal-issued ticket to the already admitted device that will sign the new
    /// certificate.  This is a public reference only; the signer still proves possession when
    /// the certificate is signed.
    pub fn set_admitting_device(&mut self, device: DeviceId) {
        self.admitting_device = Some(device);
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
    ) -> Result<DeviceCertificate, IdentityError> {
        if claim.org != self.org || self.principal.is_some_and(|expected| expected != principal) {
            return Err(IdentityError::Invalid("enrollment claim"));
        }
        let admitted_by = match self.mode {
            EnrollmentMode::OrgManaged => Admitter::OrgEnrollment(self.org),
            _ => Admitter::Device(self.admitting_device.ok_or(IdentityError::NotAdmitted)?),
        };
        Ok(DeviceCertificate {
            device: claim.device,
            principal,
            device_key: claim.device_key,
            client_class,
            key_custody: custody,
            admitted_by,
            issued_at: self.issued_at,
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
    /// Public recovery-signer identifier derived locally from the recovery code.
    pub recovery_signer: RecoverySignerId,
    /// Whether the unrecoverable-loss acknowledgment was recorded.
    pub acknowledged: bool,
}

/// Prepares a human first-device enrollment.  The recovery code is returned separately so it can
/// be shown/printed by a native client and is never sent to an authority.
pub fn prepare_human_enrollment(
    principal: PrincipalId,
    first_device: DeviceId,
    working_controller: VerifyingKey,
    second_recovery_method: bool,
    acknowledged: bool,
    recovery_code: RecoveryCode,
) -> Result<(HumanEnrollmentPlan, RecoveryCode), IdentityError> {
    if !second_recovery_method || !acknowledged {
        return Err(IdentityError::CeremonyRequired {
            proposal: rtk_types::ProposalId::from_bytes([0; 16]),
        });
    }
    let recovery_signer = recovery_code.signer_id();
    Ok((
        HumanEnrollmentPlan {
            principal,
            first_device,
            working_controller,
            recovery_signer,
            acknowledged,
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
    /// SAS rendered by the existing device.
    pub expected_sas: String,
    /// SAS compared by the user on the new device.
    pub presented_sas: String,
    /// The channel was out of band.
    pub out_of_band: bool,
    /// The user completed the ceremony confirmation.
    pub ceremony_confirmed: bool,
}

/// Validates the link ceremony before appending a device-set entry.
pub fn validate_device_link(request: &DeviceLinkRequest) -> Result<(), IdentityError> {
    if !request.out_of_band || request.expected_sas != request.presented_sas {
        return Err(IdentityError::NotAdmitted);
    }
    if !request.ceremony_confirmed {
        return Err(IdentityError::CeremonyRequired {
            proposal: rtk_types::ProposalId::from_bytes([0; 16]),
        });
    }
    Ok(())
}

impl Drop for EnrollmentToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
