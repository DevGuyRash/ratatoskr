//! Endpoint self-monitoring, admission proof gates, epoch comparison, and journal mirroring.

use crate::error::KtError;
use crate::log::KtEntry;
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
    /// A first recovery signer in the principal's identity journal that its endpoint did not make.
    UnexpectedRecoveryKey {
        key: rtk_crypto::VerifyingKey,
        /// Whether readers go by it.
        counts: bool,
        /// When the sequencer recorded it.
        recorded_at: Timestamp,
    },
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
    let entry = crate::verify_lookup(response, vrf)?;
    if response.identifier != crate::LookupIdentifier::Principal(entry.principal) {
        return Err(KtError::SignatureInvalid);
    }
    Ok(entry)
}

/// `principal`'s entry as `response` shows it at the fresh head `freshness` accepted: what a
/// reader of the entry's attributes relies on (an external-key role binding, §4.11).
pub fn principal_entry_at_fresh_head<'a>(
    freshness: &KtFreshness,
    response: &'a crate::LookupResponse,
    vrf: crate::VrfPublicKey,
    principal: rtk_types::PrincipalId,
    now: Timestamp,
) -> Result<&'a KtEntry, KtError> {
    let entry = current_entry(freshness, response, vrf, now)?;
    if entry.principal != principal {
        return Err(KtError::SignatureInvalid);
    }
    Ok(entry)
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

/// Compare authenticated reports for the same MLS epoch; different epochs are stale, not a fork.
/// The caller must supply chain-verified, KT-admitted device certificates.
pub fn compare_epoch_authenticators(
    left: &rtk_proto::Signed<rtk_proto::Checkpoint>,
    left_device: &rtk_proto::DeviceCertificate,
    right: &rtk_proto::Signed<rtk_proto::Checkpoint>,
    right_device: &rtk_proto::DeviceCertificate,
) -> Result<(), KtError> {
    let left = crate::verification::verify_checkpoint(left, left_device)?;
    let right = crate::verification::verify_checkpoint(right, right_device)?;
    if left.space != right.space || left.epoch != right.epoch {
        return Err(KtError::Stale);
    }
    if left.epoch_authenticator != right.epoch_authenticator {
        return Err(KtError::Contradicted);
    }
    Ok(())
}

/// The journal whose head the checkpoint commits to (§19). Scopes alone can coincide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalKind {
    Authority,
    Evidence,
    Audit,
}

/// A journal head anchored by an authenticated witnessed log checkpoint. These historical
/// cosignatures remain useful at restore after their admission-freshness window has elapsed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessedJournalHead {
    pub kind: JournalKind,
    pub journal_head: JournalHead,
    pub checkpoint: crate::CheckpointNote,
    pub kt_index: u64,
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
}
pub fn encode_journal_head(kind: JournalKind, head: &JournalHead) -> Result<Vec<u8>, KtError> {
    Ok(rtk_codec::to_vec(&(
        "ratatoskr.kt.journal-head",
        kind,
        head,
    ))?)
}

/// Authenticate the historical high-water mark, then compare both position and generation.
/// A fence can advance before any append; an unchanged position must retain its hash (PRD §19, C3).
/// Journal replay/chain verification and the peer transport are rtk-store/rtk-broker's.
pub fn check_journal_mirror(
    kind: JournalKind,
    last: &WitnessedJournalHead,
    current: &JournalHead,
    policy: &crate::WitnessPolicy,
    origin: &str,
    log_key: &crate::TransparencyPublicKey,
    now: Timestamp,
) -> Result<(), KtError> {
    policy.validate()?;
    let note = &last.checkpoint;
    if last.kind != kind
        || note.head().origin != origin
        || note.verify_log_signature(log_key).is_err()
        || policy.count_independent(note, now, rtk_types::DurationMs::from_millis(u64::MAX))
            < usize::from(policy.k)
        || crate::verify_inclusion(
            note.head(),
            last.kt_index,
            &encode_journal_head(kind, &last.journal_head)?,
            &last.inclusion_proof,
        )
        .is_err()
    {
        return Err(KtError::EvidenceGap);
    }
    let previous = &last.journal_head;
    if current.scope != previous.scope
        || current.position < previous.position
        || current.generation < previous.generation
        || (current.position == previous.position && current.hash != previous.hash)
    {
        return Err(KtError::EvidenceGap);
    }
    Ok(())
}
