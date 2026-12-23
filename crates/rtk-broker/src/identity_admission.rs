//! Audience-bound, completed membership evidence for identity-journal reads (PRD §4.3,
//! §4.6, §18.1–18.2, §18.7, §19). A historical home validation authenticates the invitee's
//! device; the named sequencer's receipt proves completion. Neither alone permits a read.

use std::sync::Arc;

use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{BrokerId, DeviceCertificate, JoinConsent, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{DeviceId, DurationMs, Generation, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};

/// The invitee's permission to serve its identity journal through one space's sequencer.
/// Join consent remains a separate, short-lived admission precondition. An existing member
/// signs a fresh permission without a new join consent to upgrade its historical membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPermission {
    pub principal: PrincipalId,
    pub org: rtk_types::OrgId,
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
    pub certificate: Signed<DeviceCertificate>,
    pub permission: Signed<JournalPermission>,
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

/// How long a join-consent is valid (§4.3).
const CONSENT: DurationMs = DurationMs::from_hours(1);
/// How far the clock of whoever made a KeyPackage or a certificate may be ahead: members, who judge
/// the Add at the time it is sequenced, accept no more (`rtk-mls`, `Validation::leaf`).
const CLOCK_SKEW: DurationMs = DurationMs::from_mins(1);

/// The signed consent is live for the actual inviter and one of the Welcome's addressed
/// KeyPackages at the sequencer's admission point (§4.3).
pub(crate) fn check_join(
    certificate: &DeviceCertificate,
    consent: &Signed<JoinConsent>,
    space: SpaceId,
    inviter: PrincipalId,
    references: &[rtk_proto::KeyPackageRef],
    now: Timestamp,
) -> BrokerResult<()> {
    let value = consent.verify(&certificate.device_key)?;
    if value.space != space {
        return Err(BrokerError::refused(Outcome::SignatureInvalid));
    }
    if value.inviter_principal != inviter
        || value.expiry <= now
        || !references.contains(&value.key_package_ref)
    {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    // Made on a machine whose clock is ahead. Every member would refuse the Add for that, and a
    // refused commit ends the space for them, so it is refused here, before it has an effect.
    let latest = now.saturating_add(CLOCK_SKEW);
    if value.expiry > latest.saturating_add(CONSENT) || certificate.issued_at > latest {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    Ok(())
}

/// Authenticate before issuing any historical proof. A captured permission is usable only by
/// its named sequencer; the home broker verifies the exact device against current KT here.
pub(crate) async fn validate<P, J>(
    shared: &Arc<Shared<P, J>>,
    peer: BrokerId,
    certificate: Signed<DeviceCertificate>,
    permission: Signed<JournalPermission>,
) -> BrokerResult<Signed<ValidatedAdmission>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    if !crate::identity::journal_homed_here(shared, permission.statement.principal).await? {
        return Err(BrokerError::not_found());
    }
    let now = shared.now();
    let kt = shared.kt.clone();
    let signing = shared.keys.signing().clone();
    crate::space::run_compute(shared, move || {
        let value = permission.verify(&certificate.statement.device_key)?;
        let device = &certificate.statement;
        if value.principal != device.principal
            || value.device != device.device
            || value.sequencer != peer
            || value.expires <= now
            || !kt.entry(value.principal).is_some_and(|entry| {
                entry.devices.contains(device)
                    && !entry.credentials.is_empty()
                    && entry
                        .credentials
                        .iter()
                        .all(|credential| credential.org == value.org)
            })
        {
            return Err(BrokerError::not_found());
        }
        if let Some(consent) = &value.consent {
            let consent = consent.verify(&device.device_key)?;
            if consent.space != value.space || consent.expiry <= now {
                return Err(BrokerError::not_found());
            }
        }
        Ok(Signed::sign(
            ValidatedAdmission {
                certificate: certificate.clone(),
                permission: permission.clone(),
            },
            &signing,
        )?)
    })
    .await
}

/// Verify the immutable evidence with the home key and the authenticated asking peer's key.
/// Expiry is checked at admission, never at the later read of a real membership.
pub(crate) fn permits(
    receipt: &Signed<AdmissionReceipt>,
    home: &rtk_crypto::VerifyingKey,
    peer: &rtk_crypto::VerifyingKey,
    principal: PrincipalId,
    space: SpaceId,
) -> BrokerResult<()> {
    let admission = receipt.verify(peer)?;
    let validation = admission.validation.verify(home)?;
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
        return Err(BrokerError::refused(Outcome::NotFound));
    }
    Ok(())
}
