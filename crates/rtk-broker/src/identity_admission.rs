//! Audience-bound, completed membership evidence for identity-journal reads (PRD §4.3,
//! §4.6, §18.1–18.2, §18.7, §19). A historical home validation authenticates the invitee's
//! device; the named sequencer's receipt proves completion. Neither alone permits a read.

use std::sync::Arc;

use futures::{StreamExt as _, TryStreamExt as _};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{BrokerId, DeviceCertificate, JoinConsent, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{
    DeviceId, DurationMs, Generation, OrgId, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};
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
    /// From the home's current KT entry. The opening lets the sequencer
    /// check which home can vouch for this principal before admitting it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_nonce: Option<[u8; 16]>,
    pub certificate: Signed<DeviceCertificate>,
    pub permission: Signed<JournalPermission>,
}

impl ValidatedAdmission {
    pub(crate) fn check_home(&self, org: OrgId) -> BrokerResult<()> {
        let claim = &self.permission.statement;
        if claim.org != org
            || claim.principal != self.certificate.statement.principal
            || claim.device != self.certificate.statement.device
        {
            return Err(BrokerError::refused(Outcome::SignatureInvalid));
        }
        rtk_proto::PrincipalCredential::check_home(claim.principal, org, self.home_nonce)
            .map_err(BrokerError::refused)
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

/// How long a join-consent is valid (§4.3).
const CONSENT: DurationMs = DurationMs::from_hours(1);
/// How far the clock of whoever made a KeyPackage may be ahead: members, who judge the Add at the
/// time it is sequenced, accept no more (`rtk-mls`, `Validation::leaf`). Its maker signed the
/// consent right after it.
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
    let latest = now.saturating_add(CLOCK_SKEW).saturating_add(CONSENT);
    if value.expiry > latest {
        return Err(BrokerError::refused(Outcome::PolicyInputStale));
    }
    Ok(())
}

/// Questions to homes that one session may have under way.
pub(crate) const QUESTIONS: usize = 8;
/// How long a home's answer holds.
const ANSWER_HOLDS: std::time::Duration = std::time::Duration::from_secs(30);

/// What the homes of devices answered about them, asked before a space's actor has the request that is
/// judged by it.
pub(crate) struct Vouched {
    answers: BrokerResult<Vec<Signed<ValidatedAdmission>>>,
    at: tokio::time::Instant,
}

impl Default for Vouched {
    /// Nobody was asked.
    fn default() -> Self {
        Self {
            answers: Ok(Vec::new()),
            at: tokio::time::Instant::now(),
        }
    }
}

impl Vouched {
    /// Whether a peer is to be asked about devices of `org`.
    pub(crate) fn abroad<P, J>(shared: &Shared<P, J>, org: OrgId) -> bool {
        let federation = shared.federation.as_ref();
        federation.is_some_and(|federation| federation.home_of(org).is_some())
    }

    /// Ask the home of each device whose org is a peer's, for `session`, which has [`QUESTIONS`] open at
    /// once whatever it asks for.
    pub(crate) async fn by_homes<P, J>(
        shared: &Arc<Shared<P, J>>,
        session: &crate::session::Session,
        devices: Vec<(OrgId, Signed<DeviceCertificate>, Signed<JournalPermission>)>,
    ) -> Self
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let Some(federation) = &shared.federation else {
            return Self::default();
        };
        let questions: Vec<_> = devices
            .into_iter()
            .filter(|(org, _, permission)| {
                federation.home_of(*org).is_some()
                    && permission.statement.sequencer == shared.broker_id()
            })
            .map(|(org, certificate, permission)| async move {
                let _place = session.questions.acquire().await;
                federation
                    .validate_admission(org, certificate, permission)
                    .await
            })
            .collect();
        let answers = futures::stream::iter(questions)
            .buffer_unordered(QUESTIONS)
            .try_collect();
        let answers = tokio::time::timeout(crate::federation::ANSWER_WAIT, answers)
            .await
            .unwrap_or_else(|_| Err(BrokerError::refused(Outcome::TargetUnavailable)));
        Self {
            answers,
            at: tokio::time::Instant::now(),
        }
    }

    /// The answer about exactly this certificate and permission. One that is missing or too old is to be
    /// asked for again, after `retry_after`.
    pub(crate) fn take(
        &mut self,
        certificate: &Signed<DeviceCertificate>,
        permission: &Signed<JournalPermission>,
        retry_after: DurationMs,
    ) -> BrokerResult<Signed<ValidatedAdmission>> {
        let again = BrokerError::Overloaded { retry_after };
        if self.at.elapsed() > ANSWER_HOLDS {
            return Err(again);
        }
        let answers = match &mut self.answers {
            Ok(answers) => answers,
            refused => return std::mem::replace(refused, Ok(Vec::new())).and(Err(again)),
        };
        let about = |answer: &Signed<ValidatedAdmission>| {
            answer.statement.certificate == *certificate
                && answer.statement.permission == *permission
        };
        let at = answers.iter().position(about).ok_or(again)?;
        Ok(answers.swap_remove(at))
    }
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
        let entry = kt
            .entry(value.principal)?
            .ok_or_else(BrokerError::not_found)?;
        let first = entry
            .credentials
            .first()
            .ok_or_else(BrokerError::not_found)?;
        if value.principal != device.principal
            || value.device != device.device
            || value.sequencer != peer
            || value.expires <= now
            || !entry.devices.contains(device)
            || entry.credentials.iter().any(|credential| {
                credential.org != value.org
                    || credential.principal_id != value.principal
                    || credential.home_nonce != first.home_nonce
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
                home_nonce: first.home_nonce,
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
        return Err(BrokerError::refused(Outcome::NotFound));
    }
    Ok(())
}
