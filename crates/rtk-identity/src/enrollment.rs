//! Short-lived, single-use enrollment tickets and proof-of-possession decisions.

use rtk_crypto::{
    HpkeEnvelope, KeyClass, Signature, SigningKey, StatementClass, VerifyingKey, X25519Public,
};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    ControllerSet, ControllerSignature, DeviceCertificate, KeyMaterial, Proposal, Signed,
    Statement, rendered_digest,
};
use rtk_types::{DeviceId, DurationMs, KeyCustody, OperatingParty, OrgId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::core::DeviceSet;
use crate::error::IdentityError;
use crate::recovery::{RecoveryCode, RecoverySignerId};

/// The domain-separated class for a locally generated enrollment proof.
pub const ENROLLMENT_PROOF: StatementClass =
    StatementClass::new("ratatoskr.identity.enrollment-proof", KeyClass::Device);

/// Enrollment status certified by the principal's identity authority (§13.3, §13.5).
/// An enrollment-link issuer records `probationary = true` before releasing the credential;
/// only a later authority-signed version may end that probation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalStatus {
    /// The principal whose enrollment this describes.
    pub principal: PrincipalId,
    /// Its issuing org.
    pub org: OrgId,
    /// Monotonically increasing status version, starting at one.
    pub version: u64,
    /// Whether principal-level probation is in force.
    pub probationary: bool,
    /// Authority issuance time.
    pub issued_at: Timestamp,
}

impl rtk_proto::Statement for PrincipalStatus {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.principal-status",
            rtk_crypto::KeyClass::IdentityAuthority,
        )
    }
}

impl PrincipalStatus {
    /// Link enrollment begins on probation until the authority issues a later version.
    pub fn enrolled_by_link(org: OrgId, principal: PrincipalId, issued_at: Timestamp) -> Self {
        Self {
            org,
            principal,
            issued_at,
            version: 1,
            probationary: true,
        }
    }
}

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
    /// Who holds the first device's keys. Its certificate must say the same.
    pub custody: KeyCustody,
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

    /// Take the bearer bytes a native client opened from a [`TicketGrant`] or [`TicketClaim`].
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

/// The HPKE context of a ticket's bearer token sealed to the native client that asked for it.
pub const TICKET_GRANT_CONTEXT: &[u8] = b"ratatoskr.enrollment-ticket.grant";
/// The HPKE context of a ticket's bearer token sealed back to the issuing device.
pub const TICKET_CLAIM_CONTEXT: &[u8] = b"ratatoskr.enrollment-ticket.claim";

/// What the issuing device hands its native client for one ticket (§4.2): the ticket's public
/// metadata, the key the enrolling side seals the bearer token back to, and the bearer token
/// sealed to the native client's own key. The token never travels through an API in the clear.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketGrant {
    /// The ticket's public metadata.
    pub ticket: EnrollmentTicket,
    /// The issuer's key for the token the enrolling side carries back.
    pub claim_key: X25519Public,
    /// The bearer token, sealed to the native client that asked for the ticket.
    pub sealed_token: HpkeEnvelope,
}

/// What an enrolling device presents with a ticket (§4.2): the first certificate of the new
/// principal's device set, signed by the key the device generated locally, the controller keys
/// it generated for the principal, the recovery signer it generated, its proof of possession of
/// the device key for this ticket and, for a human's first device, the enrollment ceremony the
/// human confirmed and the authenticator the human authenticated with.
///
/// A presentation without a ceremony and an authentication keeps the encoding presentations had
/// before them, so its digest, which the sealed bearer token is bound to, is the same; both
/// shapes are read, and either field written empty is refused as not canonical.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TicketPresentation {
    /// The device's self-signed first certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The new principal's controller set.
    pub controllers: ControllerSet,
    /// The recovery signer, required on a human's first device.
    pub recovery: Option<RecoverySignerBinding>,
    /// The proof of possession.
    pub proof: EnrollmentProof,
    /// A human's first-device enrollment ceremony.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ceremony: Option<FirstDeviceCeremony>,
    /// A human's authentication to the identity authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<EnrollmentAuthentication>,
}

impl<'de> Deserialize<'de> for TicketPresentation {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        const FIELDS: &[&str] = &[
            "authentication",
            "ceremony",
            "certificate",
            "controllers",
            "proof",
            "recovery",
        ];
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = TicketPresentation;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a ticket presentation, with or without a ceremony and authentication")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<TicketPresentation, M::Error> {
                // A newer field is written only when it holds a value.
                fn present<T, E: serde::de::Error>(value: Option<T>) -> Result<Option<T>, E> {
                    value
                        .map(Some)
                        .ok_or_else(|| E::custom("a newer field written empty"))
                }
                let mut certificate = None;
                let mut controllers = None;
                let mut recovery = None;
                let mut proof = None;
                let mut ceremony = None;
                let mut authentication = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "certificate" => certificate = Some(map.next_value()?),
                        "controllers" => controllers = Some(map.next_value()?),
                        "recovery" => recovery = Some(map.next_value()?),
                        "proof" => proof = Some(map.next_value()?),
                        "ceremony" => ceremony = present(map.next_value()?)?,
                        "authentication" => authentication = present(map.next_value()?)?,
                        _ => return Err(M::Error::unknown_field(&key, FIELDS)),
                    }
                }
                Ok(TicketPresentation {
                    certificate: certificate
                        .ok_or_else(|| M::Error::missing_field("certificate"))?,
                    controllers: controllers
                        .ok_or_else(|| M::Error::missing_field("controllers"))?,
                    recovery: recovery.ok_or_else(|| M::Error::missing_field("recovery"))?,
                    proof: proof.ok_or_else(|| M::Error::missing_field("proof"))?,
                    ceremony,
                    authentication,
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// The class a human's authenticator signs a first device's enrollment under (§4.2, §4.11).
pub const FIRST_DEVICE_AUTHENTICATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.first-device-authentication",
    KeyClass::Controller,
);

/// A human's first-device enrollment ceremony (§4.2, §20.1): the typed proposal the device
/// rendered, which names every key the enrollment creates and the native client the recovery
/// code is released to, and the confirmation of exactly that rendering on a separated channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstDeviceCeremony {
    /// The proposal.
    pub proposal: Proposal,
    /// Its confirmation, signed by the first device.
    pub confirmation: Signed<CeremonyConfirmation>,
}

/// A human's authenticator assertion over the first device's enrollment (§4.2): a passkey or
/// another authenticator §4.11 allows for authenticating a human to the identity authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAuthentication {
    /// The authenticator's public key.
    pub key: KeyMaterial,
    /// Its assertion over the [`FirstDeviceAuthentication`] of the enrollment.
    pub assertion: ControllerSignature,
}

impl EnrollmentAuthentication {
    /// Check that a passkey signed exactly `enrollment`, with user verification.
    pub fn verify(
        &self,
        enrollment: &FirstDeviceAuthentication,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<(), IdentityError> {
        // A person signs in to their organization with a passkey of its relying party, never with
        // a key made for this program.
        if !matches!(self.key, KeyMaterial::Passkey { .. })
            || crate::external::by_security_key(&self.assertion)
        {
            return Err(IdentityError::PolicyDenied);
        }
        crate::external::verify_webauthn(
            Some(verifier.ok_or(IdentityError::WebAuthnUnavailable)?),
            &self.key,
            FIRST_DEVICE_AUTHENTICATION,
            enrollment,
            &self.assertion,
        )
        .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// What a human's authenticator signs to enroll a first device: the invitation, the keys the
/// enrollment creates and the ceremony that showed them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstDeviceAuthentication {
    /// The invitation.
    pub ticket: EnrollmentTicketId,
    /// The new principal.
    pub principal: PrincipalId,
    /// The first device.
    pub device: DeviceId,
    /// Its key.
    pub device_key: VerifyingKey,
    /// The controller set.
    pub controllers: ControllerSet,
    /// The recovery signer.
    pub recovery_key: VerifyingKey,
    /// The enrollment ceremony's proposal.
    pub proposal: rtk_types::ProposalId,
}

impl Statement for FirstDeviceAuthentication {
    fn statement_class(&self) -> StatementClass {
        FIRST_DEVICE_AUTHENTICATION
    }
}

impl FirstDeviceAuthentication {
    /// The challenge an authenticator signs for this enrollment: the digest of the statement
    /// under its class, as the WebAuthn verifier checks it.
    pub fn challenge(&self) -> Result<[u8; 32], IdentityError> {
        rtk_crypto::signed_bytes(FIRST_DEVICE_AUTHENTICATION, self)
            .map(|bytes| rtk_crypto::sha256(&bytes))
            .map_err(|_| IdentityError::Invalid("first-device authentication"))
    }
}

/// The recovery signer a human's first device generated during enrollment (§4.2, §4.6): its
/// public key, when the device bound it, and the device key's signature over that binding in
/// the endpoint library's recovery-binding statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySignerBinding {
    /// The recovery signer's public key.
    pub key: VerifyingKey,
    /// When the device bound it.
    pub bound_at: Timestamp,
    /// The device key's signature over the binding.
    pub signature: Signature,
}

impl TicketPresentation {
    /// The digest the sealed bearer token is bound to.
    pub fn digest(&self) -> Result<[u8; 32], IdentityError> {
        rtk_proto::tagged_digest("ratatoskr.identity.ticket-presentation", self)
            .map_err(|_| IdentityError::Invalid("ticket presentation"))
    }
}

/// What the enrolling side carries back to the issuer: its presentation and the ticket's bearer
/// token sealed to the issuer's claim key, bound to that presentation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketClaim {
    /// The presentation.
    pub presentation: TicketPresentation,
    /// The bearer token, sealed to the grant's claim key.
    pub sealed_token: HpkeEnvelope,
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
    /// Provenance of the code making the offer (§3.4), covered by both signatures.
    pub client_class: rtk_types::ClientClass,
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
    [
        invitation.nonce.as_slice(),
        &offer.nonce,
        offer.client_class.as_str().as_bytes(),
    ]
    .concat()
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

/// The second loss case of §4.6, as a new device carries it to its principal's identity
/// authority: its certificate and the rotation of the recovery signer to a fresh code, both
/// signed by the recovery signer a native client derived locally from the code, and the new
/// device's own signature over the rotation. The code is consumed: once the rotation is
/// recorded, the old code admits nothing.
///
/// It carries the announcement that opens the objection window, signed by the new device. The
/// authority journals it before anyone can meet the device, so a thief who typed a stolen code
/// cannot leave it out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecoveryAdmission {
    /// The new device's certificate, admitted by the recovery signer.
    pub certificate: Signed<DeviceCertificate>,
    /// The recovery signer's rotation to the key of the next code.
    pub rotation: Signed<crate::core::RecoveryKeyRotation>,
    /// The new device's signature over the rotation.
    pub device_signature: Signature,
    /// The new device's announcement of the recovery.
    pub announcement: Signed<crate::journal::RecoveryAnnouncement>,
    /// The controllers it brings, where the device is the person's own and serves no agent
    /// (§12.9). The announcement names them, so they cannot be left out on the way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controllers: Option<crate::controller_recovery::RecoveredControllers>,
}

impl<'de> Deserialize<'de> for RecoveryAdmission {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            certificate: Signed<DeviceCertificate>,
            rotation: Signed<crate::core::RecoveryKeyRotation>,
            device_signature: Signature,
            announcement: Signed<crate::journal::RecoveryAnnouncement>,
            #[serde(default)]
            controllers:
                rtk_proto::compat::Newer<Option<crate::controller_recovery::RecoveredControllers>>,
        }
        let fields: Fields = rtk_proto::compat::fields(deserializer)?;
        Ok(Self {
            certificate: fields.certificate,
            rotation: fields.rotation,
            device_signature: fields.device_signature,
            announcement: fields.announcement,
            controllers: fields.controllers.0,
        })
    }
}

impl RecoveryAdmission {
    /// Refuse this admission unless the announcement is the admitted device's own and dated like its
    /// certificate, which must not be later than `now`: one from the future would never open a
    /// window.
    pub fn check(&self, now: Timestamp) -> Result<(), IdentityError> {
        let certificate = &self.certificate.statement;
        crate::journal::RecoveryAnnouncement::of_recovered(
            &self.announcement,
            certificate,
            self.controllers.as_ref(),
        )?;
        if certificate.issued_at.is_ahead_of(now) {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }

    /// The journal record that opens the objection window for this admission (§4.6), where `signer`
    /// is the recovery signer that made it. It admits the device and changes the code in one.
    pub fn announced(
        &self,
        signer: VerifyingKey,
        now: Timestamp,
    ) -> Result<crate::journal::IdentityRecord, IdentityError> {
        self.check(now)?;
        let code = crate::journal::SpentCode {
            signer,
            rotation: self.rotation.clone(),
            device_signature: self.device_signature,
        };
        code.check(&self.certificate)?;
        Ok(crate::journal::IdentityRecord::Recovery {
            announcement: self.announcement.clone(),
            authority: None,
            certificate: Some(self.certificate.clone()),
            controllers: self.controllers.clone(),
            code: Some(code),
        })
    }
}

/// What a new device asks a person's recovery client for (§4.6): to certify it for `principal`.
/// None of it is secret, and none of it is trusted: the person compares it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRequest {
    /// The principal to recover.
    pub principal: PrincipalId,
    /// The new device.
    pub device: DeviceId,
    /// Its key.
    pub device_key: VerifyingKey,
}

/// What the recovery client answers: both statements signed with the recovery signer the code
/// yields. The new device completes it into a [`RecoveryAdmission`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryProof {
    /// The new device's certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The recovery signer's rotation to the key of the next code.
    pub rotation: Signed<crate::core::RecoveryKeyRotation>,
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
        Self::sign_ticket(ticket.id, device, key)
    }

    /// Makes a proof for the ticket `ticket` with the locally generated device key, on a device
    /// that never sees the bearer token: only the issuer checks the token, at redemption.
    pub fn sign_ticket(
        ticket: EnrollmentTicketId,
        device: DeviceId,
        key: &SigningKey,
    ) -> Result<Self, IdentityError> {
        if key.class() != KeyClass::Device {
            return Err(IdentityError::PolicyDenied);
        }
        let device_key = key.verifying_key();
        let statement = EnrollmentProofStatement {
            ticket,
            device,
            device_key,
        };
        let signature = key
            .sign(ENROLLMENT_PROOF, &statement)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Ok(Self {
            ticket,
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
            custody: KeyCustody::PrincipalHeld,
            issued_at: now,
            expiry,
            token_digest: token.digest(),
            used: false,
        };
        Ok((ticket, token))
    }

    /// The same ticket for a service whose keys `operator` holds (§4.1), such as a gateway. The
    /// device must declare that custody, so every member learns who operates it.
    pub fn operated_by(mut self, operator: OperatingParty) -> Result<Self, IdentityError> {
        if self.mode != EnrollmentMode::AgentTicket {
            return Err(IdentityError::PolicyDenied);
        }
        self.custody = KeyCustody::OperatedBy(operator);
        Ok(self)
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

    /// Redeems the ticket exactly once with an enrolling device's presentation (§4.2): unexpired,
    /// unused, with its bearer token and a valid proof of possession, for a device whose
    /// self-signed certificate starts the device set of exactly the principal the ticket names,
    /// as a native client whose keys are held by whom the ticket names. The device key, the
    /// controller keys and the recovery signer are all distinct. A human's first device brings the
    /// recovery signer it generated and a second controller key, so that no one key changes the
    /// set (§4.5, §4.6, §12.9). Nothing is consumed when a check fails.
    ///
    /// A human's first device must also bring its enrollment ceremony, confirmed on a separated
    /// channel over `rendering` (the caller's rendering of the ceremony's proposal, which it has
    /// checked names exactly this presentation's keys), and the human's authentication with an
    /// authenticator, verified by `verifier`; without a verifier the enrollment is refused
    /// `capability-absent`. The credential is never issued before both.
    pub fn redeem_presentation(
        &mut self,
        token: &EnrollmentToken,
        presentation: &TicketPresentation,
        rendering: Option<&str>,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
        now: Timestamp,
    ) -> Result<EnrollmentClaim, IdentityError> {
        let principal = self
            .principal
            .ok_or(IdentityError::Invalid("ticket names no principal"))?;
        if !matches!(
            self.mode,
            EnrollmentMode::AgentTicket | EnrollmentMode::HumanFirstDevice
        ) {
            return Err(IdentityError::PolicyDenied);
        }
        let proof = &presentation.proof;
        let certificate = &presentation.certificate.statement;
        let expected = DeviceCertificate {
            device: proof.device,
            principal,
            device_key: proof.device_key,
            client_class: rtk_types::ClientClass::Native,
            key_custody: self.custody.clone(),
            admitted_by: Admitter::Device(proof.device),
            issued_at: certificate.issued_at,
        };
        if *certificate != expected
            || certificate.issued_at < self.issued_at
            || certificate.issued_at.is_ahead_of(now)
        {
            return Err(IdentityError::NotAdmitted);
        }
        presentation
            .certificate
            .verify(&proof.device_key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let controllers = &presentation.controllers;
        let id = |key: &KeyMaterial| key.id().map_err(|_| IdentityError::Invalid("public key"));
        let mut keys = std::collections::BTreeSet::new();
        for key in controllers
            .keys()
            .iter()
            .cloned()
            .chain(std::iter::once(KeyMaterial::Ed25519(proof.device_key)))
            .chain(
                presentation
                    .recovery
                    .iter()
                    .map(|recovery| KeyMaterial::Ed25519(recovery.key)),
            )
        {
            if !keys.insert(id(&key)?) {
                return Err(IdentityError::PolicyDenied);
            }
        }
        if self.mode == EnrollmentMode::HumanFirstDevice {
            let Some(recovery) = &presentation.recovery else {
                return Err(IdentityError::PolicyDenied);
            };
            if controllers.keys().len() < 2 || controllers.change_threshold() < 2 {
                return Err(IdentityError::PolicyDenied);
            }
            let ceremony = presentation
                .ceremony
                .as_ref()
                .ok_or(IdentityError::PolicyDenied)?;
            verify_first_device_ceremony(ceremony, principal, proof, rendering, now)?;
            let authentication = presentation
                .authentication
                .as_ref()
                .ok_or(IdentityError::PolicyDenied)?;
            authentication.verify(
                &FirstDeviceAuthentication {
                    ticket: self.id,
                    principal,
                    device: proof.device,
                    device_key: proof.device_key,
                    controllers: controllers.clone(),
                    recovery_key: recovery.key,
                    proposal: ceremony.proposal.id,
                },
                verifier,
            )?;
        }
        self.redeem(token, proof, now)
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

/// A human's first-device ceremony (§20.1): confirmed by the first device itself, before it
/// holds any identity, over exactly `rendering` of the proposal, which names this principal,
/// on a separated channel within the proposal's lifetime.
fn verify_first_device_ceremony(
    ceremony: &FirstDeviceCeremony,
    principal: PrincipalId,
    proof: &EnrollmentProof,
    rendering: Option<&str>,
    now: Timestamp,
) -> Result<(), IdentityError> {
    let proposal = &ceremony.proposal;
    let refused = || IdentityError::CeremonyRequired {
        proposal: proposal.id,
    };
    let rendering = rendering.ok_or_else(refused)?;
    let confirmed = ceremony
        .confirmation
        .verify(&proof.device_key)
        .map_err(|_| refused())?;
    if confirmed.proposal != proposal.id
        || proposal.principal != principal
        || proposal.class != CeremonyClass::FirstDeviceEnrollment
        || confirmed.class != proposal.class
        || confirmed.decision != CeremonyDecision::Confirm
        || confirmed.device != proof.device
        || confirmed.confirmed_at < proposal.created_at
        || confirmed.confirmed_at >= proposal.expiry
        || confirmed.confirmed_at.is_ahead_of(now)
        || confirmed.channel != CeremonyChannel::SeparateDevice
        || rendered_digest(proposal, rendering)
            .map_err(|_| IdentityError::Invalid("ceremony digest"))?
            != confirmed.rendered
    {
        return Err(refused());
    }
    Ok(())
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
        || confirmed.channel != CeremonyChannel::SeparateDevice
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
    /// The principal has no separate device yet: the comparison may be confirmed in the approving
    /// machine's own shell, "without a separated confirmation" (§20.1).
    pub first_separate_device: bool,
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
    // Once the principal has a device its agents cannot drive, the person confirms there and not on
    // the machine that links the new one (§20.1). The caller checks where that device stands.
    let confirming = device_set
        .device(request.confirmation.statement.device)
        .filter(|device| device.is_active())
        .ok_or(IdentityError::NotAdmitted)?;
    let confirmation = request
        .confirmation
        .verify(&confirming.current_key())
        .map_err(|_| IdentityError::SignatureInvalid)?;
    if confirmation.proposal != request.proposal.id
        || request.proposal.principal != device_set.principal()
        || request.proposal.class != CeremonyClass::DeviceLinking
        || confirmation.class != request.proposal.class
        || confirmation.decision != CeremonyDecision::Confirm
        || confirmation.confirmed_at < request.proposal.created_at
        || confirmation.confirmed_at >= request.proposal.expiry
        || (confirmation.channel == CeremonyChannel::SharedShell
            && (!request.first_separate_device || confirmation.device != request.approving_device))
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

/// Direct authority admission (§4.3). The device countersigns the exact issued certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAdmissionProof {
    pub certificate_digest: [u8; 32],
}

impl Statement for DeviceAdmissionProof {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.authority.device-admission-proof",
            KeyClass::Device,
        )
    }
}

impl DeviceAdmissionProof {
    pub fn of(certificate: &Signed<DeviceCertificate>) -> Result<Self, IdentityError> {
        let certificate_digest =
            rtk_proto::tagged_digest("ratatoskr.authority.device-certificate", certificate)
                .map_err(|_| IdentityError::Invalid("device certificate"))?;
        Ok(Self { certificate_digest })
    }
}

/// Evidence kept with an immutable admission, never with its rotated current view (§4.3–§4.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceProof {
    /// Only the initial enrollment path can use the self-signature or authority attestation.
    Enrollment,
    /// Signature of DeviceAdmissionProof. Its digest is reconstructed from the signed certificate.
    Direct(Signature),
    /// The contract of the original link, omitting the fields implied by the certificate.
    Link(Box<LinkEvidence>),
    /// A recovery already includes the new device's signed announcement.
    Recovery(Box<Signed<crate::RecoveryAnnouncement>>),
    ExternalRecovery(
        Box<Signed<crate::RecoveryAnnouncement>>,
        Box<crate::RecoveryRoleUse>,
    ),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkEvidence {
    org: OrgId,
    invitation_nonce: [u8; 32],
    expires: Timestamp,
    offer_nonce: [u8; 32],
    signature: Signature,
}

impl DeviceProof {
    pub fn recovery(
        announcement: &Signed<crate::RecoveryAnnouncement>,
        rotation: &crate::RecoveryKeyRotation,
    ) -> Self {
        let announcement = Box::new(announcement.clone());
        match &rotation.role {
            Some(role) => Self::ExternalRecovery(announcement, role.clone()),
            None => Self::Recovery(announcement),
        }
    }

    /// The new device's signature for a direct admission.
    pub fn direct(
        certificate: &Signed<DeviceCertificate>,
        key: &SigningKey,
    ) -> Result<Self, IdentityError> {
        let proof = DeviceAdmissionProof::of(certificate)?;
        let signature = key
            .sign(proof.statement_class(), &proof)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Ok(Self::Direct(signature))
    }

    /// Retain the answer verified during the link ceremony.
    pub fn link(invitation: &LinkInvitation, offer: &Signed<LinkOffer>) -> Self {
        Self::Link(Box::new(LinkEvidence {
            org: invitation.org,
            invitation_nonce: invitation.nonce,
            expires: invitation.expires,
            offer_nonce: offer.statement.nonce,
            signature: offer.signature,
        }))
    }

    pub(crate) fn verify(
        &self,
        signed: &Signed<DeviceCertificate>,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let cert = &signed.statement;
        match self {
            Self::Enrollment => Err(IdentityError::NotAdmitted),
            Self::Direct(signature) => {
                let proof = DeviceAdmissionProof::of(signed)?;
                crate::known::signed(&cert.device_key, proof.statement_class(), &proof, signature)
            }
            Self::Link(evidence) => {
                let Admitter::Device(approving_device) = cert.admitted_by else {
                    return Err(IdentityError::NotAdmitted);
                };
                let invitation = LinkInvitation {
                    principal: cert.principal,
                    approving_device,
                    approving_key: *signer,
                    org: evidence.org,
                    nonce: evidence.invitation_nonce,
                    expires: evidence.expires,
                };
                let offer = LinkOffer {
                    client_class: cert.client_class,
                    invitation: invitation.digest()?,
                    device: cert.device,
                    device_key: cert.device_key,
                    nonce: evidence.offer_nonce,
                };
                // Expiry belongs to the ceremony. A later reader verifies the signed transcript.
                crate::known::signed(
                    &cert.device_key,
                    DEVICE_LINK_OFFER,
                    &offer,
                    &evidence.signature,
                )
            }
            Self::Recovery(announcement) | Self::ExternalRecovery(announcement, _) => {
                let expected = crate::RecoveryAnnouncement {
                    controller_set: announcement.statement.controller_set.clone(),
                    ..crate::RecoveryAnnouncement::recovered(cert)
                };
                if cert.admitted_by != Admitter::RecoverySigner(cert.principal)
                    || announcement.statement != expected
                {
                    return Err(IdentityError::NotAdmitted);
                }
                crate::known::verify(announcement, &cert.device_key)
            }
        }
    }
}
