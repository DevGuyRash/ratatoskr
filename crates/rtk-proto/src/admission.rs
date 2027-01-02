//! Completed membership and sequencer evidence shared by journal readers and
//! custodians (PRD §4.3, §7.11, §18.1–2). Expiry is checked at admission.
use crate::{
    BrokerId, DeviceCertificate, JoinConsent, PrincipalCredential, ProtoError, Signed, Statement,
};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_types::{DeviceId, Generation, OrgId, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// The invitee's permission to serve its identity journal through one space's sequencer.
/// Join consent remains a separate, short-lived admission precondition. An existing member
/// signs a fresh permission without a new join consent to upgrade its historical membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPermission {
    /// Home directory evidence carried to an appointed sequencer (§18.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<Box<Signed<crate::endpoint_feeds::HomeCheck>>>,
    pub principal: PrincipalId,
    pub org: OrgId,
    pub device: DeviceId,
    pub space: SpaceId,
    pub sequencer: BrokerId,
    pub expires: Timestamp,
    pub consent: Option<Signed<JoinConsent>>,
}

impl Statement for JournalPermission {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.identity.journal-permission", KeyClass::Device)
    }
}

/// Historical authentication of the permission, signed by the principal's home broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedAdmission {
    /// From the home's current KT entry. The opening lets the sequencer
    /// check which home can vouch for this principal before admitting it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_nonce: Option<[u8; 16]>,
    pub certificate: Signed<DeviceCertificate>,
    pub permission: Signed<JournalPermission>,
}

impl ValidatedAdmission {
    /// Check that `org`, whose broker signed this, is the home the principal's ID names (§18.1).
    pub fn check_home(&self, org: OrgId) -> Result<(), ProtoError> {
        let claim = &self.permission.statement;
        if claim.org != org
            || claim.principal != self.certificate.statement.principal
            || claim.device != self.certificate.statement.device
        {
            return Err(ProtoError::Refused(Outcome::SignatureInvalid));
        }
        PrincipalCredential::check_home(claim.principal, org, self.home_nonce)
            .map_err(ProtoError::Refused)
    }
}

impl Statement for ValidatedAdmission {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.identity.validated-admission", KeyClass::Broker)
    }
}

/// The designated sequencer's completed admission, kept independently of the rotating roster
/// certificate. The home signature keeps its authentication valid after device removal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionReceipt {
    pub validation: Signed<ValidatedAdmission>,
    pub generation: Generation,
    pub joined_at: Seq,
    pub accepted_at: Timestamp,
}

impl Statement for AdmissionReceipt {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.identity.completed-admission", KeyClass::Broker)
    }
}

/// Check the home validation, device permission and completed admission together, and between two
/// brokers that the principal belongs to the home that validated it.
/// The caller supplies both pinned keys and checks the intended reader.
pub fn verified<'a>(
    receipt: &'a Signed<AdmissionReceipt>,
    home: &rtk_crypto::VerifyingKey,
    peer: &rtk_crypto::VerifyingKey,
    principal: PrincipalId,
    space: SpaceId,
) -> Result<Option<&'a JournalPermission>, ProtoError> {
    let admission = receipt.verify(peer)?;
    let validation = admission.validation.verify(home)?;
    if home != peer {
        validation.check_home(validation.permission.statement.org)?;
    }
    let permission = validation
        .permission
        .verify(&validation.certificate.statement.device_key)?;
    if permission.principal != principal
        || permission.principal != validation.certificate.statement.principal
        || permission.device != validation.certificate.statement.device
        || permission.space != space
        || permission.sequencer != BrokerId::from_key(peer)
        || permission.expires <= admission.accepted_at
    {
        return Ok(None);
    }
    Ok(Some(permission))
}
