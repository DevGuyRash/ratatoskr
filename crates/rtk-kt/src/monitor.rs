//! Endpoint self-monitoring, admission proof gates, epoch comparison, and journal mirroring.

use crate::error::KtError;
use crate::log::{KtEntry, LogHead};
use crate::policy::KtFreshness;
use rtk_proto::JournalHead;
use rtk_types::{PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// Unexpected signed/recorded items are preserved so the alert names what changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MonitorAlert {
    UnexpectedDevice(rtk_proto::DeviceCertificate),
    UnexpectedCustodianKey(rtk_proto::CustodianKeyCertificate),
    UnexpectedControllerSet {
        principal: PrincipalId,
        controller_set: Option<rtk_proto::ControllerSet>,
    },
    UnexpectedAttribute(crate::KtAttribute),
}

pub fn monitor_principal(
    expected: &KtEntry,
    response: &crate::LookupResponse,
    vrf: crate::VrfPublicKey,
    freshness: &KtFreshness,
    now: Timestamp,
) -> Result<Vec<MonitorAlert>, KtError> {
    let observed = current_entry(freshness, response, vrf, now)?;
    if observed.principal != expected.principal {
        return Err(KtError::SignatureInvalid);
    }
    let mut alerts = Vec::new();
    for device in &observed.devices {
        if !expected.devices.contains(device) {
            alerts.push(MonitorAlert::UnexpectedDevice(device.clone()));
        }
    }
    for key in &observed.custodian_keys {
        if !expected.custodian_keys.contains(key) {
            alerts.push(MonitorAlert::UnexpectedCustodianKey(key.clone()));
        }
    }
    if expected.controller_set != observed.controller_set {
        alerts.push(MonitorAlert::UnexpectedControllerSet {
            principal: observed.principal,
            controller_set: observed.controller_set.clone(),
        });
    }
    for attribute in &observed.attributes {
        if !expected.attributes.contains(attribute) {
            alerts.push(MonitorAlert::UnexpectedAttribute(attribute.clone()));
        }
    }
    Ok(alerts)
}

fn current_entry<'a>(
    freshness: &KtFreshness,
    response: &'a crate::LookupResponse,
    vrf: crate::VrfPublicKey,
    now: Timestamp,
) -> Result<&'a KtEntry, KtError> {
    let accepted = freshness.require_fresh(now)?;
    if accepted.head() != &response.head {
        return Err(KtError::Stale);
    }
    crate::verify_lookup(response, vrf)
}

/// Admission requires the exact certificate in the current authenticated state. Certificate-chain
/// authorization is rtk-identity's separate check; the KT proof cannot substitute an unrelated leaf.
pub fn require_inclusion_at_fresh_head(
    freshness: &KtFreshness,
    response: &crate::LookupResponse,
    vrf: crate::VrfPublicKey,
    certificate: &rtk_proto::DeviceCertificate,
    now: Timestamp,
) -> Result<(), KtError> {
    let entry = current_entry(freshness, response, vrf, now)?;
    if certificate.principal != entry.principal || !entry.devices.contains(certificate) {
        return Err(KtError::SignatureInvalid);
    }
    Ok(())
}

/// Sealing requires the exact current custodian certificate and its principal's device.
pub fn require_custodian_inclusion_at_fresh_head(
    freshness: &KtFreshness,
    response: &crate::LookupResponse,
    vrf: crate::VrfPublicKey,
    certificate: &rtk_proto::CustodianKeyCertificate,
    now: Timestamp,
) -> Result<(), KtError> {
    let entry = current_entry(freshness, response, vrf, now)?;
    if !entry.custodian_keys.contains(certificate)
        || !entry.devices.iter().any(|device| {
            device.device == certificate.device && device.principal == entry.principal
        })
    {
        return Err(KtError::SignatureInvalid);
    }
    Ok(())
}

/// Compare MLS epoch authenticators through a direct member path.
pub fn compare_epoch_authenticators(left: [u8; 32], right: [u8; 32]) -> Result<(), KtError> {
    if left == right {
        Ok(())
    } else {
        Err(KtError::Contradicted)
    }
}

/// A witness-anchored journal head and its KT inclusion evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessedJournalHead {
    /// The journal head that was witnessed.
    pub journal_head: JournalHead,
    /// KT head carrying the journal-head leaf.
    pub kt_head: LogHead,
    /// KT leaf index.
    pub kt_index: u64,
    /// Canonical journal-head leaf bytes.
    #[serde(with = "serde_bytes")]
    pub leaf: Vec<u8>,
    /// Inclusion proof at `kt_head`.
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    /// Time observed by the driver.
    pub observed_at: Timestamp,
}

/// Detect a journal that starts behind its last witnessed head.
pub fn check_journal_mirror(
    last_witnessed: &WitnessedJournalHead,
    current: &JournalHead,
) -> Result<(), KtError> {
    if current.scope != last_witnessed.journal_head.scope
        || current.position < last_witnessed.journal_head.position
        || (current.position == last_witnessed.journal_head.position
            && current.hash != last_witnessed.journal_head.hash)
    {
        return Err(KtError::Contradicted);
    }
    Ok(())
}
